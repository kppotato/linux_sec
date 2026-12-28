package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

const incidentMaxPerAgent = 200

// incidentStore 入侵节点存储：每主机一个文件 data/incidents/<agent>.json。
// 按 IncidentID 幂等合并、按 EventID 去重信号；已人工关闭的节点不会被旧数据重新打开，
// 只有出现新的行为信号（新 EventID/Count 增长）才会重新进入 ongoing。
type incidentStore struct {
	mu    sync.RWMutex
	dir   string
	nodes map[string][]*model.IntrusionNode // agentID -> nodes
}

func newIncidentStore(dir string) (*incidentStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &incidentStore{dir: dir, nodes: map[string][]*model.IntrusionNode{}}
	s.load()
	return s, nil
}

func (s *incidentStore) path(agentID string) string {
	return filepath.Join(s.dir, safeName(agentID)+".json")
}

func (s *incidentStore) load() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			continue
		}
		var f struct {
			AgentID string                 `json:"agent_id"`
			Nodes   []*model.IntrusionNode `json:"nodes"`
		}
		if err := json.Unmarshal(data, &f); err != nil {
			continue
		}
		agentID := f.AgentID
		if agentID == "" {
			agentID = strings.TrimSuffix(e.Name(), ".json")
		}
		var valid []*model.IntrusionNode
		for _, n := range f.Nodes {
			if n != nil && n.IncidentID != "" {
				if n.AgentID == "" {
					n.AgentID = agentID
				}
				valid = append(valid, n)
			}
		}
		s.nodes[agentID] = valid
	}
}

func (s *incidentStore) flushLocked(agentID string) error {
	nodes := s.nodes[agentID]
	if nodes == nil {
		nodes = []*model.IntrusionNode{}
	}
	data, err := json.MarshalIndent(map[string]any{"agent_id": agentID, "nodes": nodes}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return err
	}
	return atomicWrite(s.path(agentID), data)
}

// Apply 应用一批入侵节点增量（新建/追加信号/状态变化），返回处理的节点数。
func (s *incidentStore) Apply(rep *model.IncidentReport) (accepted int, err error) {
	if rep == nil || rep.AgentID == "" {
		return 0, os.ErrInvalid
	}
	now := rep.SentAt
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.nodes[rep.AgentID]
	byID := map[string]*model.IntrusionNode{}
	for _, n := range list {
		byID[n.IncidentID] = n
	}
	for i := range rep.Nodes {
		in := rep.Nodes[i]
		if in.IncidentID == "" {
			continue
		}
		if in.AgentID == "" {
			in.AgentID = rep.AgentID
		}
		if in.FirstSeen.IsZero() {
			in.FirstSeen = now
		}
		if in.LastSeen.IsZero() {
			in.LastSeen = now
		}
		if cur, ok := byID[in.IncidentID]; ok {
			mergeIncident(cur, &in, now)
		} else {
			cp := in
			if cp.State == "" {
				cp.State = model.StateOpen
			}
			if len(cp.StateHistory) == 0 {
				cp.StateHistory = []model.StateChange{{State: cp.State, Reason: cp.StateReason, At: cp.FirstSeen}}
			}
			list = append(list, &cp)
			byID[cp.IncidentID] = &cp
		}
		accepted++
	}
	list = pruneIncidents(list, now)
	s.nodes[rep.AgentID] = list
	return accepted, s.flushLocked(rep.AgentID)
}

// mergeIncident 合并增量：信号按 EventID 去重追加；状态以 incoming 为准，但已 closed 的节点
// 只有出现新的行为信号才允许重新打开。
func mergeIncident(cur, in *model.IntrusionNode, now time.Time) {
	oldState := cur.State
	oldClosed := oldState == model.StateClosed

	// 合并信号（按 EventID 去重）。
	seen := map[string]bool{}
	for _, s := range cur.Signals {
		if s.EventID != "" {
			seen[s.EventID] = true
		}
	}
	newSignal := false
	for _, s := range in.Signals {
		if s.EventID != "" {
			if seen[s.EventID] {
				continue
			}
			seen[s.EventID] = true
		}
		cur.Signals = append(cur.Signals, s)
		newSignal = true
	}
	if len(cur.Signals) > 200 {
		cur.Signals = cur.Signals[len(cur.Signals)-200:]
	}
	// 合并网络/文件/证据。
	cur.Network = mergeNetEvents(cur.Network, in.Network)
	cur.Files = mergeFileEvents(cur.Files, in.Files)
	cur.Evidence = mergeEvidence(cur.Evidence, in.Evidence)

	if in.Score > cur.Score {
		cur.Score = in.Score
	}
	if in.Severity != "" && in.Severity.Order() < cur.Severity.Order() {
		cur.Severity = in.Severity
	}
	if in.LastSeen.After(cur.LastSeen) {
		cur.LastSeen = in.LastSeen
	}
	if in.Count > cur.Count {
		cur.Count = in.Count
	}
	if in.EntryRule != "" && cur.EntryRule == "" {
		cur.EntryRule = in.EntryRule
		cur.EntryTitle = in.EntryTitle
	}
	if cur.Container == nil && in.Container != nil {
		cur.Container = in.Container
	}
	if cur.ServiceProc == nil && in.ServiceProc != nil {
		cur.ServiceProc = in.ServiceProc
	}
	if cur.EntryProc == nil && in.EntryProc != nil {
		cur.EntryProc = in.EntryProc
	}
	if len(cur.Chain) == 0 && len(in.Chain) > 0 {
		cur.Chain = in.Chain
	}
	if in.Hostname != "" {
		cur.Hostname = in.Hostname
	}
	cur.DataComplete = in.DataComplete
	cur.CorrelationKey = in.CorrelationKey
	cur.Fingerprint = in.Fingerprint

	// 状态合并。
	switch {
	case oldClosed:
		if newSignal || in.Count > cur.Count {
			// 已关闭后出现新的行为：重新打开。
			cur.State = in.State
			if cur.State == model.StateClosed || cur.State == "" {
				cur.State = model.StateOngoing
			}
			cur.ClosedBy, cur.ClosedAt = "", time.Time{}
			cur.StateReason = "关闭后再次出现关联行为"
			cur.StateHistory = append(cur.StateHistory, model.StateChange{State: cur.State, Reason: cur.StateReason, At: now})
		}
		// 否则保持 closed，不接受状态回退。
	default:
		if in.State != "" && in.State != cur.State {
			cur.State = in.State
			cur.StateReason = in.StateReason
			cur.StateHistory = append(cur.StateHistory, model.StateChange{State: in.State, Reason: in.StateReason, At: now})
		} else if in.StateReason != "" && in.StateReason != cur.StateReason && in.State == cur.State {
			cur.StateReason = in.StateReason
		}
	}
	if len(cur.StateHistory) > 100 {
		cur.StateHistory = cur.StateHistory[len(cur.StateHistory)-100:]
	}
}

func mergeNetEvents(a, b []model.NetEvent) []model.NetEvent {
	seen := map[string]bool{}
	for _, x := range a {
		seen[x.EventID+"|"+x.RemoteIP+":"+itoaServer(x.RemotePort)] = true
	}
	for _, x := range b {
		k := x.EventID + "|" + x.RemoteIP + ":" + itoaServer(x.RemotePort)
		if !seen[k] {
			seen[k] = true
			a = append(a, x)
		}
	}
	if len(a) > 50 {
		a = a[len(a)-50:]
	}
	return a
}

func mergeFileEvents(a, b []model.FileEvent) []model.FileEvent {
	seen := map[string]bool{}
	for _, x := range a {
		seen[x.EventID+"|"+x.Path+"|"+x.Operation] = true
	}
	for _, x := range b {
		k := x.EventID + "|" + x.Path + "|" + x.Operation
		if !seen[k] {
			seen[k] = true
			a = append(a, x)
		}
	}
	if len(a) > 100 {
		a = a[len(a)-100:]
	}
	return a
}

func mergeEvidence(a, b []model.Evidence) []model.Evidence {
	seen := map[string]bool{}
	for _, x := range a {
		seen[x.Kind+"|"+x.Value] = true
	}
	for _, x := range b {
		k := x.Kind + "|" + x.Value
		if !seen[k] {
			seen[k] = true
			a = append(a, x)
		}
	}
	if len(a) > 100 {
		a = a[len(a)-100:]
	}
	return a
}

func itoaServer(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// pruneIncidents 超过上限时只淘汰最旧的已关闭节点；未关闭（open/ongoing/quiet/unknown）
// 的攻击记录绝不静默删除（宁可超限也不丢证据）。
func pruneIncidents(list []*model.IntrusionNode, now time.Time) []*model.IntrusionNode {
	if len(list) <= incidentMaxPerAgent {
		return list
	}
	closed := make([]*model.IntrusionNode, 0)
	for _, n := range list {
		if n.State == model.StateClosed {
			closed = append(closed, n)
		}
	}
	sort.Slice(closed, func(i, j int) bool { return closed[i].LastSeen.Before(closed[j].LastSeen) })
	excess := len(list) - incidentMaxPerAgent
	drop := map[string]bool{}
	for i := 0; i < len(closed) && excess > 0; i++ {
		drop[closed[i].IncidentID] = true
		excess--
	}
	if len(drop) == 0 {
		return list // 全是未关闭节点：保留，不丢证据
	}
	out := make([]*model.IntrusionNode, 0, len(list)-len(drop))
	for _, n := range list {
		if !drop[n.IncidentID] {
			out = append(out, n)
		}
	}
	return out
}

// List 查询入侵节点（可按 agent/state/severity/关键字过滤），按最近活动倒序。
func (s *incidentStore) List(agentID, state, severity, query string, limit int) []model.IntrusionNode {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := strings.ToLower(strings.TrimSpace(query))
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []model.IntrusionNode
	for id, list := range s.nodes {
		if agentID != "" && id != agentID {
			continue
		}
		for _, n := range list {
			if state != "" && n.State != state {
				continue
			}
			if severity != "" && string(n.Severity) != strings.ToLower(severity) {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(n.IncidentID+n.EntryTitle+n.EntryRule+n.Hostname+containerName(n)+n.StateReason), q) {
				continue
			}
			out = append(out, *n)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].IncidentID < out[j].IncidentID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func containerName(n *model.IntrusionNode) string {
	if n.Container == nil {
		return ""
	}
	return n.Container.Name + n.Container.Key + n.Container.ShortID
}

// Get 查询单个入侵节点；agentID 为空时跨主机查找。
func (s *incidentStore) Get(agentID, id string) (model.IntrusionNode, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for aid, list := range s.nodes {
		if agentID != "" && aid != agentID {
			continue
		}
		for _, n := range list {
			if n.IncidentID == id {
				return *n, true
			}
		}
	}
	return model.IntrusionNode{}, false
}

// Close 人工关闭入侵节点，返回更新后的节点。
func (s *incidentStore) Close(agentID, id, by, reason string, now time.Time) (model.IntrusionNode, bool) {
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if by == "" {
		by = "manual"
	}
	for aid, list := range s.nodes {
		if agentID != "" && aid != agentID {
			continue
		}
		for _, n := range list {
			if n.IncidentID != id {
				continue
			}
			if n.State != model.StateClosed {
				n.State = model.StateClosed
				n.ClosedBy = by
				n.ClosedAt = now
				n.StateReason = reason
				n.StateHistory = append(n.StateHistory, model.StateChange{State: model.StateClosed, Reason: reason, At: now})
				_ = s.flushLocked(aid)
			}
			return *n, true
		}
	}
	return model.IntrusionNode{}, false
}

// Stats 返回某主机活动/未知入侵节点数。
func (s *incidentStore) Stats(agentID string) (active, unknown int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, n := range s.nodes[agentID] {
		if n.State == model.StateClosed {
			continue
		}
		active++
		if n.State == model.StateUnknown {
			unknown++
		}
	}
	return
}
