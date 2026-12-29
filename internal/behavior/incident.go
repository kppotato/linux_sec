package behavior

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 入侵节点聚合与状态机（v1.1）：
//   - EventID 标识一次具体行为事件；CorrelationKey 关联同一主机/容器/服务；
//   - IncidentID 标识一次具体入侵事件：同一容器不同时间的两次攻击 = 两个 Incident；
//   - 状态：Open → Ongoing → Quiet（暂未发现后续行为，未确认解决）→ Closed（人工/明确处置）；
//     采集不完整/容器消失/Agent 离线 → Unknown，禁止自动 Closed。

// IncidentOptions 聚合与状态参数。
type IncidentOptions struct {
	Window      time.Duration // 同一入侵的事件聚合窗口（默认 60s）
	QuietAfter  time.Duration // 无后续行为多久后转 Quiet（默认 15m）
	DedupWindow time.Duration // 同一事件指纹去重窗口（默认 5m）
	MaxNodes    int           // 本地保留的入侵节点上限（默认 200）
}

// DefaultIncidentOptions 默认参数。
func DefaultIncidentOptions() IncidentOptions {
	return IncidentOptions{
		Window:      60 * time.Second,
		QuietAfter:  15 * time.Minute,
		DedupWindow: 5 * time.Minute,
		MaxNodes:    200,
	}
}

func (o IncidentOptions) withDefaults() IncidentOptions {
	d := DefaultIncidentOptions()
	if o.Window <= 0 {
		o.Window = d.Window
	}
	if o.QuietAfter <= 0 {
		o.QuietAfter = d.QuietAfter
	}
	if o.DedupWindow <= 0 {
		o.DedupWindow = d.DedupWindow
	}
	if o.MaxNodes <= 0 {
		o.MaxNodes = d.MaxNodes
	}
	return o
}

// crossSourceWindow 同一进程（已确认 ProcessKey）与同一规则在 auditd 与 /proc 快照间
// 视为同一次行为的时间窗口；过长会误合并同一进程的重复执行，过短则无法跨源去重。
const crossSourceWindow = 2 * time.Second

// seenSignal 跨源去重记录（保留原始 EventID 与采集来源，便于优先保留 auditd 证据）。
type seenSignal struct {
	at         time.Time
	incidentID string
	idx        int
	eventID    string
	source     string
}

// IncidentTracker 入侵节点聚合器 + 本地持久化状态机。
type IncidentTracker struct {
	mu           sync.Mutex
	path         string
	hostID       string
	hostname     string
	opts         IncidentOptions
	nodes        map[string]*model.IntrusionNode
	lastSeen     map[string]time.Time  // eventFP -> 上次发生时间（去重窗口）
	seenEvents   map[string]seenSignal // EventID -> 已入库信号（精确去重）
	seenIdentity map[string]seenSignal // rule|完整 ProcessKey -> 已入库信号（跨源时间窗口去重）
	dirty        map[string]bool
	// pending 记录尚未得到服务端确认（或尚未成功写入本地 spool）的入侵节点 ID，
	// 随 incidents.json 一起落盘；进程崩溃/重启后据此补发，避免高危入侵节点丢失。
	pending map[string]bool
	// closed 记录服务端已人工关闭的 Incident（同步后不再被自动状态覆盖）。
	closed map[string]bool
}

// NewIncidentTracker 创建/加载入侵节点跟踪器；path 为空表示仅内存。
func NewIncidentTracker(path, hostID, hostname string, opts IncidentOptions) *IncidentTracker {
	t := &IncidentTracker{
		path:         path,
		hostID:       hostID,
		hostname:     hostname,
		opts:         opts.withDefaults(),
		nodes:        map[string]*model.IntrusionNode{},
		lastSeen:     map[string]time.Time{},
		seenEvents:   map[string]seenSignal{},
		seenIdentity: map[string]seenSignal{},
		dirty:        map[string]bool{},
		pending:      map[string]bool{},
		closed:       map[string]bool{},
	}
	t.load()
	return t
}

// pruneSeenLocked 清理过期的跨源去重索引并限制其容量，防止长期运行内存增长。
func (t *IncidentTracker) pruneSeenLocked(now time.Time) {
	const maxSeen = 8192
	for k, v := range t.seenEvents {
		if now.Sub(v.at) > t.opts.DedupWindow {
			delete(t.seenEvents, k)
		}
	}
	for k, v := range t.seenIdentity {
		if now.Sub(v.at) > crossSourceWindow {
			delete(t.seenIdentity, k)
		}
	}
	for len(t.seenEvents) > maxSeen {
		var oldest string
		var at time.Time
		for k, v := range t.seenEvents {
			if oldest == "" || v.at.Before(at) {
				oldest, at = k, v.at
			}
		}
		delete(t.seenEvents, oldest)
	}
	for len(t.seenIdentity) > maxSeen {
		var oldest string
		var at time.Time
		for k, v := range t.seenIdentity {
			if oldest == "" || v.at.Before(at) {
				oldest, at = k, v.at
			}
		}
		delete(t.seenIdentity, oldest)
	}
}

// preferAuditSignal 若同一 EventID / 进程事件先前由快照记录、现在由 auditd 精确捕获，
// 则用 auditd 版本替换信号，保留原始 EventID 与更精确的采集来源，避免证据降级。
func (t *IncidentTracker) preferAuditSignal(s seenSignal, ev model.BehaviorEvent) bool {
	if ev.Source != "auditd" || s.source == "auditd" {
		return false
	}
	node, ok := t.nodes[s.incidentID]
	if !ok || s.idx >= len(node.Signals) || node.Signals[s.idx].EventID != s.eventID {
		return false
	}
	node.Signals[s.idx] = ev
	t.dirty[s.incidentID] = true
	return true
}

// IncidentID 生成一次具体入侵的 ID（基于关联键 + 入口事件，一次攻击一个 ID）。
func IncidentID(corrKey, entryEventID string) string {
	return "inc-" + shortHash(corrKey+"|"+entryEventID)
}

// EventFingerprint 生成事件指纹（去重/聚合用，不含 PID、短 ID、临时端口等不稳定字段）。
func EventFingerprint(ev model.BehaviorEvent) string {
	target := rePIDs.ReplaceAllString(strings.ToLower(ev.Target), "")
	target = strings.Join(strings.Fields(target), " ")
	return shortHash(ev.Rule + "|" + ev.Pattern + "|" + ContainerKey(ev.Container) + "|" + target)
}

var rePIDs = regexp.MustCompile(`pid=\d+|ppid=\d+`)

// Feed 输入本轮行为事件，返回需要上报/更新的入侵节点（含状态变化）。
// complete=false 表示本轮采集不完整（采集源降级/容器不可见等），此时不判定 Quiet，相关节点转 Unknown。
func (t *IncidentTracker) Feed(events []model.BehaviorEvent, now time.Time, complete bool) []model.IntrusionNode {
	if t == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.nodes == nil {
		t.nodes = map[string]*model.IntrusionNode{}
	}
	if t.lastSeen == nil {
		t.lastSeen = map[string]time.Time{}
	}
	if t.dirty == nil {
		t.dirty = map[string]bool{}
	}
	if t.pending == nil {
		t.pending = map[string]bool{}
	}

	t.pruneSeenLocked(now)
	touched := map[string]bool{}
	for i := range events {
		ev := events[i]
		if ev.Time.IsZero() {
			ev.Time = now
		}
		if ev.EventID == "" {
			ev.EventID = EventID(ev.Rule, ev.Pattern, derefProc(ev.Proc), ev.Time)
		}
		ev.Detail = Redact(ev.Detail)
		ev.Target = Redact(ev.Target)
		ev.Chain = RedactChain(ev.Chain)

		// 1) 精确 EventID 去重：auditd 与 /proc 快照重复上报同一事件时只保留一次信号，
		//    若先前由快照记录、现在由 auditd 捕获，则替换为 auditd 证据。
		if prev, ok := t.seenEvents[ev.EventID]; ok && now.Sub(prev.at) <= t.opts.DedupWindow {
			t.preferAuditSignal(prev, ev)
			continue
		}
		// 2) 跨源身份去重：仅当 ProcessKey 完整（HostID+PID+StartTime 已确认）时，
		//    同一进程同一规则在 2s 内视为同一次行为；不完整身份不做身份合并。
		key := derefProc(ev.Proc)
		identityKey := ""
		if !key.Incomplete && key.PID > 0 && key.StartTime > 0 {
			identityKey = ev.Rule + "|" + key.Key()
			if prev, ok := t.seenIdentity[identityKey]; ok && now.Sub(prev.at) <= crossSourceWindow {
				t.preferAuditSignal(prev, ev)
				continue
			}
		}

		fp := EventFingerprint(ev)
		corr := correlationOf(t.hostID, ev)
		node := t.findNode(corr, ev, now)
		t.lastSeen[fp] = now

		if node == nil {
			node = t.newNode(corr, ev, now, complete)
			t.nodes[node.IncidentID] = node
		} else {
			appendSignal(node, ev, now)
			if node.State == model.StateClosed {
				// 已关闭的入侵再次出现新行为：重新打开。
				setState(node, model.StateOngoing, "关闭后再次出现关联行为", now)
			} else {
				setState(node, model.StateOngoing, "", now)
			}
			node.DataComplete = complete
		}
		// 记录跨源去重索引（指向刚入库的信号，保留原始 EventID 与采集来源）。
		rec := seenSignal{
			at:         now,
			incidentID: node.IncidentID,
			idx:        len(node.Signals) - 1,
			eventID:    ev.EventID,
			source:     ev.Source,
		}
		t.seenEvents[ev.EventID] = rec
		if identityKey != "" {
			t.seenIdentity[identityKey] = rec
		}
		// 每次发生都计数并保留 EventID/时间/证据，不做丢弃。
		node.Count++
		touched[node.IncidentID] = true
		t.dirty[node.IncidentID] = true
	}

	// 本轮未出现新事件的活动节点：按采集完整性推进状态。
	for id, node := range t.nodes {
		if touched[id] {
			continue
		}
		if node.State == model.StateClosed {
			continue
		}
		if !complete {
			if node.State != model.StateUnknown {
				setState(node, model.StateUnknown, "采集不完整（采集源降级/容器或主机不可见），无法判断攻击是否结束", now)
				node.DataComplete = false
				t.dirty[id] = true
			}
			continue
		}
		if node.State == model.StateUnknown {
			// 采集恢复：按最后活动时间回到 Ongoing/Quiet。
			if now.Sub(node.LastSeen) <= t.opts.QuietAfter {
				setState(node, model.StateOngoing, "采集恢复，观察中", now)
			} else {
				setState(node, model.StateQuiet, "采集恢复，暂未发现后续行为（尚未确认解决）", now)
			}
			node.DataComplete = true
			t.dirty[id] = true
			continue
		}
		if (node.State == model.StateOpen || node.State == model.StateOngoing) && now.Sub(node.LastSeen) > t.opts.QuietAfter {
			setState(node, model.StateQuiet, "连续无后续行为，尚未确认解决", now)
			node.DataComplete = true
			t.dirty[id] = true
		}
	}

	// 清理过期的去重记录。
	for fp, at := range t.lastSeen {
		if now.Sub(at) > 2*t.opts.DedupWindow {
			delete(t.lastSeen, fp)
		}
	}

	t.pruneLocked()
	// 本轮需要上报的节点先记入 pending 并随状态一起落盘：只有调用方 Ack（服务端确认或
	// 成功写入 spool）后才清除；若上报失败且未落 spool、或进程此时崩溃，重启后仍会补发。
	for id := range t.dirty {
		if t.nodes[id] != nil {
			t.pending[id] = true
		}
	}
	t.saveLocked()

	out := make([]model.IntrusionNode, 0, len(t.dirty))
	for id := range t.dirty {
		if n := t.nodes[id]; n != nil {
			out = append(out, cloneNode(n))
		}
	}
	t.dirty = map[string]bool{}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].FirstSeen.Equal(out[j].FirstSeen) {
			return out[i].FirstSeen.Before(out[j].FirstSeen)
		}
		return out[i].IncidentID < out[j].IncidentID
	})
	return out
}

func derefProc(k *model.ProcessKey) model.ProcessKey {
	if k == nil {
		return model.ProcessKey{}
	}
	return *k
}

// correlationOf 计算事件的关联键（主机 + 容器逻辑身份 + 服务）。
func correlationOf(hostID string, ev model.BehaviorEvent) string {
	service := ""
	if idx := serviceFromChain(ev.Chain); idx >= 0 {
		service = normalizeComm(ev.Chain[idx].Comm)
	}
	if service == "" && IsServiceProc(ev.Comm) {
		service = normalizeComm(ev.Comm)
	}
	if service == "" {
		service = normalizeComm(ev.Comm)
	}
	return CorrelationKey(hostID, ev.Container, service)
}

func (t *IncidentTracker) findNode(corr string, ev model.BehaviorEvent, now time.Time) *model.IntrusionNode {
	var best *model.IntrusionNode
	for _, n := range t.nodes {
		if n.CorrelationKey != corr {
			continue
		}
		if n.State == model.StateClosed {
			// 已关闭节点只在聚合窗口内出现新行为时重新打开；更晚的攻击视为新的 Incident。
			if now.Sub(n.LastSeen) <= t.opts.Window {
				if best == nil {
					best = n
				}
			}
			continue
		}
		// 进程存在祖先/后代关系，或同服务在聚合窗口内。
		if sharesProcess(n, ev) || now.Sub(n.LastSeen) <= t.opts.Window {
			if best == nil || n.LastSeen.After(best.LastSeen) {
				best = n
			}
		}
	}
	return best
}

func sharesProcess(n *model.IntrusionNode, ev model.BehaviorEvent) bool {
	if ev.Proc != nil {
		if n.EntryProc != nil && n.EntryProc.PID == ev.Proc.PID {
			return true
		}
		if n.ServiceProc != nil && n.ServiceProc.PID == ev.Proc.PID {
			return true
		}
	}
	pids := map[int]bool{}
	for _, s := range n.Signals {
		if s.Proc != nil {
			pids[s.Proc.PID] = true
		}
		for _, c := range s.Chain {
			pids[c.PID] = true
		}
	}
	for _, c := range ev.Chain {
		if pids[c.PID] {
			return true
		}
	}
	if ev.Proc != nil && pids[ev.Proc.PID] {
		return true
	}
	return false
}

func (t *IncidentTracker) newNode(corr string, ev model.BehaviorEvent, now time.Time, complete bool) *model.IntrusionNode {
	id := IncidentID(corr, ev.EventID)
	n := &model.IntrusionNode{
		IncidentID:     id,
		CorrelationKey: corr,
		Fingerprint:    EventFingerprint(ev),
		AgentID:        t.hostID,
		Hostname:       t.hostname,
		Container:      ev.Container,
		State:          model.StateOpen,
		Severity:       ev.Severity,
		Score:          ev.Score,
		EntryRule:      ev.Rule,
		EntryTitle:     ev.Title,
		FirstSeen:      now,
		LastSeen:       now,
		Chain:          ev.Chain,
		Signals:        []model.BehaviorEvent{ev},
		DataComplete:   complete,
	}
	if n.Score == 0 {
		n.Score = ev.BaseScore
	}
	// 入口/服务进程定位。
	idx := serviceFromChain(ev.Chain)
	if idx >= 0 {
		n.ServiceProc = ProcRefFromNode(ev.Chain[idx], t.hostID)
	}
	if IsServiceProc(ev.Comm) && n.ServiceProc == nil {
		n.ServiceProc = &model.ProcRef{Comm: ev.Comm, Key: derefProc(ev.Proc)}
	}
	if len(ev.Chain) > 0 {
		last := ev.Chain[len(ev.Chain)-1]
		n.EntryProc = ProcRefFromNode(last, t.hostID)
	} else if ev.Proc != nil {
		n.EntryProc = &model.ProcRef{PID: ev.Proc.PID, Comm: ev.Comm, Key: *ev.Proc}
	}
	// 入口即服务进程自身（文件/网络/自身行为类）：ServiceProc = EntryProc。
	if n.ServiceProc == nil && IsServiceProc(ev.Comm) {
		n.ServiceProc = n.EntryProc
	}
	if ev.Container != nil {
		n.Container = ev.Container
	}
	collectNodeArtifacts(n, ev)
	addEvidence(n, ev.Evidence)
	addState(n, model.StateOpen, "发现入侵行为", now)
	return n
}

func appendSignal(n *model.IntrusionNode, ev model.BehaviorEvent, now time.Time) {
	n.Signals = append(n.Signals, ev)
	if len(n.Signals) > 200 {
		n.Signals = n.Signals[len(n.Signals)-200:]
	}
	if ev.Time.After(n.LastSeen) {
		n.LastSeen = ev.Time
	} else if now.After(n.LastSeen) {
		n.LastSeen = now
	}
	if ev.Severity.Order() < n.Severity.Order() {
		n.Severity = ev.Severity
	}
	// 综合评分：新信号若更高则取更高，否则按关联加分（封顶 100）。
	if ev.Score > n.Score {
		n.Score = ev.Score
	} else {
		n.Score += 5
	}
	if n.Score > 100 {
		n.Score = 100
	}
	if s := SeverityFromScore(n.Score); s.Order() < n.Severity.Order() {
		n.Severity = s
	}
	if len(n.Chain) == 0 && len(ev.Chain) > 0 {
		n.Chain = ev.Chain
	}
	// 更高分的入口信号可提升 EntryRule，但 IncidentID 不变。
	if ev.Kind == "entry" && n.EntryRule != ev.Rule && n.EntryProc == nil {
		n.EntryRule = ev.Rule
		n.EntryTitle = ev.Title
	}
	collectNodeArtifacts(n, ev)
	addEvidence(n, ev.Evidence)
	if n.Container == nil && ev.Container != nil {
		n.Container = ev.Container
	}
}

func collectNodeArtifacts(n *model.IntrusionNode, ev model.BehaviorEvent) {
	n.Network = append(n.Network, ev.Network...)
	if len(n.Network) > 50 {
		n.Network = n.Network[len(n.Network)-50:]
	}
	n.Files = append(n.Files, ev.Files...)
	if len(n.Files) > 100 {
		n.Files = n.Files[len(n.Files)-100:]
	}
}

func addEvidence(n *model.IntrusionNode, ev []model.Evidence) {
	for _, e := range ev {
		e.Value = Redact(e.Value)
		dup := false
		for _, x := range n.Evidence {
			if x.Kind == e.Kind && x.Value == e.Value {
				dup = true
				break
			}
		}
		if !dup {
			n.Evidence = append(n.Evidence, e)
		}
	}
	if len(n.Evidence) > 100 {
		n.Evidence = n.Evidence[len(n.Evidence)-100:]
	}
}

func setState(n *model.IntrusionNode, state, reason string, now time.Time) {
	if n.State == state && (reason == "" || n.StateReason == reason) {
		return
	}
	n.State = state
	n.StateReason = reason
	addState(n, state, reason, now)
}

func addState(n *model.IntrusionNode, state, reason string, now time.Time) {
	n.StateHistory = append(n.StateHistory, model.StateChange{State: state, Reason: reason, At: now})
	if len(n.StateHistory) > 100 {
		n.StateHistory = n.StateHistory[len(n.StateHistory)-100:]
	}
}

// MarkClosed 人工/明确处置关闭（服务端同步或本地调用）。
func (t *IncidentTracker) MarkClosed(incidentID, by, reason string, now time.Time) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	n := t.nodes[incidentID]
	if n == nil {
		return
	}
	n.State = model.StateClosed
	n.ClosedBy = by
	n.ClosedAt = now
	n.StateReason = reason
	addState(n, model.StateClosed, reason, now)
	t.closed[incidentID] = true
	t.dirty[incidentID] = true
	if t.pending == nil {
		t.pending = map[string]bool{}
	}
	t.pending[incidentID] = true
	t.saveLocked()
}

// Get 返回某个入侵节点副本。
func (t *IncidentTracker) Get(incidentID string) (model.IntrusionNode, bool) {
	if t == nil {
		return model.IntrusionNode{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	n := t.nodes[incidentID]
	if n == nil {
		return model.IntrusionNode{}, false
	}
	return cloneNode(n), true
}

// List 返回全部入侵节点（按首次发现时间倒序）。
func (t *IncidentTracker) List() []model.IntrusionNode {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]model.IntrusionNode, 0, len(t.nodes))
	for _, n := range t.nodes {
		out = append(out, cloneNode(n))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeen.After(out[j].FirstSeen) })
	return out
}

// Stats 返回活动/未知节点数（心跳统计用）。
func (t *IncidentTracker) Stats() (active, unknown int) {
	if t == nil {
		return 0, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, n := range t.nodes {
		switch n.State {
		case model.StateClosed:
		case model.StateUnknown:
			unknown++
			active++
		default:
			active++
		}
	}
	return
}

// MarkDirty 标记需要重新上报（如人工关闭同步）。
func (t *IncidentTracker) MarkDirty(incidentID string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dirty[incidentID] = true
	if t.pending == nil {
		t.pending = map[string]bool{}
	}
	if t.nodes[incidentID] != nil {
		t.pending[incidentID] = true
	}
	t.saveLocked()
}

// PendingNodes 返回尚未被确认（未 Ack）的入侵节点副本，用于上报失败重试与重启后补发。
// 调用方成功上报（或成功写入本地 spool）后必须调用 Ack 清除；服务端按 EventID 幂等，重复投递安全。
func (t *IncidentTracker) PendingNodes() []model.IntrusionNode {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.pending) == 0 {
		return nil
	}
	out := make([]model.IntrusionNode, 0, len(t.pending))
	for id := range t.pending {
		if n := t.nodes[id]; n != nil {
			out = append(out, cloneNode(n))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].FirstSeen.Equal(out[j].FirstSeen) {
			return out[i].FirstSeen.Before(out[j].FirstSeen)
		}
		return out[i].IncidentID < out[j].IncidentID
	})
	return out
}

// Ack 标记指定入侵节点已成功上报（服务端确认或已写入本地 spool），从待确认集合移除并落盘。
func (t *IncidentTracker) Ack(incidentIDs []string) {
	if t == nil || len(incidentIDs) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	changed := false
	for _, id := range incidentIDs {
		if t.pending[id] {
			delete(t.pending, id)
			changed = true
		}
	}
	if changed {
		t.saveLocked()
	}
}

// pruneLocked 只淘汰已关闭（closed）的节点，并把被淘汰节点归档到独立追加文件。
// open/ongoing/quiet/unknown 等活动节点绝不静默删除；超出上限时由 Overflow() 上报容量告警。
func (t *IncidentTracker) pruneLocked() {
	if len(t.nodes) <= t.opts.MaxNodes {
		return
	}
	var closed []*model.IntrusionNode
	for _, n := range t.nodes {
		if n.State == model.StateClosed {
			closed = append(closed, n)
		}
	}
	sort.Slice(closed, func(i, j int) bool { return closed[i].LastSeen.Before(closed[j].LastSeen) })
	excess := len(t.nodes) - t.opts.MaxNodes
	for i := 0; i < len(closed) && excess > 0; i++ {
		t.archiveNodeLocked(closed[i])
		delete(t.nodes, closed[i].IncidentID)
		delete(t.pending, closed[i].IncidentID)
		excess--
	}
}

// Overflow 返回超出本地节点上限的未关闭节点数量（>0 表示存储容量告警，需人工介入/扩容）。
func (t *IncidentTracker) Overflow() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if n := len(t.nodes) - t.opts.MaxNodes; n > 0 {
		return n
	}
	return 0
}

// archiveNodeLocked 把被淘汰的已关闭节点追加写入 <state>/incidents-archive.jsonl，保留完整证据。
func (t *IncidentTracker) archiveNodeLocked(n *model.IntrusionNode) {
	if t.path == "" || n == nil {
		return
	}
	archive := strings.TrimSuffix(t.path, ".json") + "-archive.jsonl"
	data, err := json.Marshal(n)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(archive), 0o755); err != nil {
		return
	}
	f, err := os.OpenFile(archive, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

// ---------------- 持久化 ----------------

type incidentFile struct {
	Nodes    []*model.IntrusionNode `json:"nodes"`
	LastSeen map[string]int64       `json:"last_seen,omitempty"` // eventFP -> unix
	Pending  []string               `json:"pending,omitempty"`   // 尚未被服务端确认的入侵节点 ID（重启后补发）
}

func (t *IncidentTracker) load() {
	if t.path == "" {
		return
	}
	data, err := os.ReadFile(t.path)
	if err != nil {
		return
	}
	var f incidentFile
	if err := json.Unmarshal(data, &f); err != nil {
		return
	}
	for _, n := range f.Nodes {
		if n != nil && n.IncidentID != "" {
			t.nodes[n.IncidentID] = n
			if n.State == model.StateClosed {
				t.closed[n.IncidentID] = true
			}
		}
	}
	for k, v := range f.LastSeen {
		t.lastSeen[k] = time.Unix(0, v)
	}
	if t.pending == nil {
		t.pending = map[string]bool{}
	}
	for _, id := range f.Pending {
		if t.nodes[id] != nil {
			t.pending[id] = true
		}
	}
}

func (t *IncidentTracker) saveLocked() {
	if t.path == "" {
		return
	}
	f := incidentFile{Nodes: make([]*model.IntrusionNode, 0, len(t.nodes)), LastSeen: map[string]int64{}}
	for _, n := range t.nodes {
		f.Nodes = append(f.Nodes, n)
	}
	sort.Slice(f.Nodes, func(i, j int) bool { return f.Nodes[i].FirstSeen.Before(f.Nodes[j].FirstSeen) })
	for k, v := range t.lastSeen {
		f.LastSeen[k] = v.UnixNano()
	}
	for id := range t.pending {
		if t.nodes[id] != nil {
			f.Pending = append(f.Pending, id)
		}
	}
	sort.Strings(f.Pending)
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return
	}
	dir := filepath.Dir(t.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	// 临时文件 → fsync → 原子 rename → 目录 fsync：确保崩溃/掉电时 pending 与节点状态不丢失。
	tmp := t.path + ".tmp"
	fh, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	if _, err := fh.Write(data); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return
	}
	if err := fh.Close(); err != nil {
		_ = os.Remove(tmp)
		return
	}
	if err := os.Rename(tmp, t.path); err != nil {
		_ = os.Remove(tmp)
		return
	}
	syncDirPath(dir)
}

// syncDirPath 对目录 fsync（best-effort），保证 rename 结果持久化。
func syncDirPath(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func cloneNode(n *model.IntrusionNode) model.IntrusionNode {
	if n == nil {
		return model.IntrusionNode{}
	}
	cp := *n
	cp.Signals = append([]model.BehaviorEvent(nil), n.Signals...)
	cp.Chain = append([]model.ProcNode(nil), n.Chain...)
	cp.Network = append([]model.NetEvent(nil), n.Network...)
	cp.Files = append([]model.FileEvent(nil), n.Files...)
	cp.Evidence = append([]model.Evidence(nil), n.Evidence...)
	cp.StateHistory = append([]model.StateChange(nil), n.StateHistory...)
	return cp
}
