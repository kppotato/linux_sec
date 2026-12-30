package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

var errIncidentPersistenceIndeterminate = errors.New("事件状态持久化结果不确定，需要恢复核对")

const (
	incidentMaxPerAgent = 200
	// incidentFlushInterval 入侵节点持久化批量刷盘间隔：Apply 只标记脏主机，
	// 后台按该间隔合并写盘，避免每收到一次上报就整文件序列化 + 重写。
	incidentFlushInterval = 500 * time.Millisecond
)

// incidentStore 入侵节点存储：每主机一个文件 data/incidents/<agent>.json。
// 按 IncidentID 幂等合并、按 EventID 去重信号；已人工关闭的节点不会被旧数据重新打开，
// 只有出现新的行为信号（新 EventID 或 Count 增长）才会重新进入 ongoing。
// 写入采用脏标记 + 后台定时批量刷盘；人工关闭（Close）同步落盘，退出时 Shutdown() 兜底刷盘并报告错误。
type incidentStore struct {
	mu            sync.RWMutex
	dir           string
	nodes         map[string][]*model.IntrusionNode // agentID -> nodes
	versions      map[string]uint64                 // agentID -> durable snapshot version
	closeOps      map[string]map[string]string      // agentID -> incidentID -> 审计操作 ID
	dirty         map[string]bool                   // 待刷盘的主机
	writeSnapshot func(path string, data []byte) error
	flushInterval time.Duration
	stopCh        chan struct{}
	doneCh        chan struct{}
	stopOnce      sync.Once
}

func newIncidentStore(dir string) (*incidentStore, error) {
	return newIncidentStoreWithInterval(dir, incidentFlushInterval)
}

// newIncidentStoreWithInterval interval<=0 表示关闭后台刷盘（每次 Apply 同步落盘，便于测试/调试）。
func newIncidentStoreWithInterval(dir string, interval time.Duration) (*incidentStore, error) {
	if err := ensurePrivateDirectory(dir, 0o755); err != nil {
		return nil, err
	}
	s := &incidentStore{
		dir:           dir,
		nodes:         map[string][]*model.IntrusionNode{},
		versions:      map[string]uint64{},
		closeOps:      map[string]map[string]string{},
		dirty:         map[string]bool{},
		writeSnapshot: atomicWritePrivate,
		flushInterval: interval,
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	if interval > 0 {
		go s.flushLoop()
	} else {
		close(s.doneCh)
	}
	return s, nil
}

func (s *incidentStore) flushLoop() {
	t := time.NewTicker(s.flushInterval)
	defer t.Stop()
	defer close(s.doneCh)
	for {
		select {
		case <-s.stopCh:
			return
		case <-t.C:
			s.mu.Lock()
			if err := s.flushDirtyLocked(); err != nil {
				log.Printf("[server] 入侵节点刷盘失败: %v", err)
			}
			s.mu.Unlock()
		}
	}
}

// Flush 立即把所有脏主机的入侵节点写入磁盘（测试、退出前调用）。
func (s *incidentStore) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushDirtyLocked()
}

// FlushAgent 立即持久化指定主机的入侵节点快照，供持久化 ACK 路径使用。
func (s *incidentStore) FlushAgent(agentID string) error {
	if agentID == "" {
		return os.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty[agentID] {
		return nil
	}
	if err := s.flushLocked(agentID); err != nil {
		return fmt.Errorf("刷新入侵节点快照失败 Agent=%q path=%s: %w", agentID, s.path(agentID), err)
	}
	delete(s.dirty, agentID)
	return nil
}

// Shutdown 停止后台刷盘，并在每次调用时重试剩余脏数据的最终刷盘。
func (s *incidentStore) Shutdown() error {
	s.stopOnce.Do(func() {
		if s.flushInterval > 0 {
			close(s.stopCh)
			<-s.doneCh
		}
	})
	return s.Flush()
}

// flushDirtyLocked 写入所有标记为脏的主机；失败的主机保留脏标记，下个周期重试。
func (s *incidentStore) flushDirtyLocked() error {
	var firstErr error
	for agentID := range s.dirty {
		if err := s.flushLocked(agentID); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("刷新入侵节点快照失败 Agent=%q path=%s: %w", agentID, s.path(agentID), err)
			}
			continue
		}
		delete(s.dirty, agentID)
	}
	return firstErr
}

func (s *incidentStore) path(agentID string) string {
	return filepath.Join(s.dir, safeName(agentID)+".json")
}

func readAgentDataFile(path, agentID string) ([]byte, error) {
	if agentID == "" {
		agentID = strings.TrimSuffix(filepath.Base(path), ".json")
	}
	f, err := openRegularFileNoFollow(path)
	if err != nil {
		return nil, fmt.Errorf("安全打开业务数据文件 %s (Agent %q) 失败: %w", path, agentID, err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("读取业务数据文件 %s (Agent %q) 失败: %w", path, agentID, err)
	}
	return data, nil
}

func validateAgentDataFilename(path, agentID string) error {
	fileAgentID := strings.TrimSuffix(filepath.Base(path), ".json")
	if agentID == "" || safeName(agentID) != fileAgentID {
		return fmt.Errorf("业务数据文件名与内部 AgentID 不一致: path=%s filename_agent=%q internal_agent=%q", path, fileAgentID, agentID)
	}
	return nil
}

func validateDataJSONArrays(path, agentID string, data []byte, fields ...string) error {
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(data, &shape); err != nil {
		return fmt.Errorf("解析业务数据文件 %s (Agent %q) 失败: %w", path, agentID, err)
	}
	if shape == nil {
		return fmt.Errorf("业务数据文件 %s (Agent %q) 顶层必须是 JSON 对象", path, agentID)
	}
	for _, field := range fields {
		raw, ok := shape[field]
		value := bytes.TrimSpace(raw)
		if !ok || len(value) == 0 || value[0] != '[' {
			return fmt.Errorf("业务数据文件 %s (Agent %q) 字段 %q 缺失或不是数组，拒绝当作空证据加载", path, agentID, field)
		}
	}
	return nil
}

func (s *incidentStore) load() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("读取入侵节点目录 %s 失败: %w", s.dir, err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(s.dir, e.Name())
		fileAgentID := strings.TrimSuffix(e.Name(), ".json")
		data, err := readAgentDataFile(path, fileAgentID)
		if err != nil {
			return err
		}
		if err := validateDataJSONArrays(path, fileAgentID, data, "nodes"); err != nil {
			return err
		}
		var f struct {
			AgentID  string                 `json:"agent_id"`
			Version  uint64                 `json:"snapshot_version,omitempty"`
			Nodes    []*model.IntrusionNode `json:"nodes"`
			CloseOps map[string]string      `json:"close_ops,omitempty"`
		}
		if err := json.Unmarshal(data, &f); err != nil {
			return fmt.Errorf("解析入侵节点文件 %s (Agent %q) 失败: %w", path, fileAgentID, err)
		}
		agentID := f.AgentID
		if agentID == "" {
			agentID = fileAgentID
			for _, n := range f.Nodes {
				if n != nil && n.AgentID != "" {
					agentID = n.AgentID
					break
				}
			}
		}
		if err := validateAgentDataFilename(path, agentID); err != nil {
			return err
		}
		valid := make([]*model.IntrusionNode, 0, len(f.Nodes))
		for i, n := range f.Nodes {
			if n == nil || n.IncidentID == "" {
				return fmt.Errorf("入侵节点文件 %s (Agent %q) 第 %d 条记录缺少有效 incident_id", path, agentID, i)
			}
			if n.AgentID != "" && n.AgentID != agentID {
				return fmt.Errorf("入侵节点文件 %s (Agent %q) 内部节点 AgentID 不匹配: %q", path, agentID, n.AgentID)
			}
			if n.AgentID == "" {
				n.AgentID = agentID
			}
			sanitizeIncident(n)
			valid = append(valid, n)
		}
		for incidentID, opID := range f.CloseOps {
			if incidentID == "" || opID == "" {
				return fmt.Errorf("入侵节点文件 %s (Agent %q) 含无效关闭操作标记", path, agentID)
			}
		}
		s.nodes[agentID] = valid
		s.versions[agentID] = f.Version
		if len(f.CloseOps) > 0 {
			s.closeOps[agentID] = f.CloseOps
		}
	}
	return nil
}

func (s *incidentStore) snapshotDataLocked(agentID string, version uint64) ([]byte, error) {
	nodes := s.nodes[agentID]
	if nodes == nil {
		nodes = []*model.IntrusionNode{}
	}
	ops := make(map[string]string)
	for _, n := range nodes {
		if opID := s.closeOps[agentID][n.IncidentID]; opID != "" {
			ops[n.IncidentID] = opID
		}
	}
	return json.MarshalIndent(struct {
		AgentID  string                 `json:"agent_id"`
		Version  uint64                 `json:"snapshot_version,omitempty"`
		Nodes    []*model.IntrusionNode `json:"nodes"`
		CloseOps map[string]string      `json:"close_ops,omitempty"`
	}{AgentID: agentID, Version: version, Nodes: nodes, CloseOps: ops}, "", "  ")
}

func (s *incidentStore) flushLocked(agentID string) error {
	data, err := s.snapshotDataLocked(agentID, s.versions[agentID])
	if err != nil {
		return err
	}
	if err := ensurePrivateDirectory(s.dir, 0o755); err != nil {
		return err
	}
	write := s.writeSnapshot
	if write == nil {
		write = atomicWritePrivate
	}
	return write(s.path(agentID), data)
}

// applyLocked 应用入侵增量；调用方必须持有 s.mu。
func (s *incidentStore) applyLocked(rep *model.IncidentReport) (accepted int, err error) {
	if rep == nil || rep.AgentID == "" {
		return 0, os.ErrInvalid
	}
	now := rep.SentAt
	if now.IsZero() {
		now = time.Now()
	}
	list := s.nodes[rep.AgentID]
	byID := map[string]*model.IntrusionNode{}
	for _, n := range list {
		byID[n.IncidentID] = n
	}
	nodes := rep.Nodes
	if len(nodes) > incidentMaxNodesPerReport {
		nodes = nodes[len(nodes)-incidentMaxNodesPerReport:]
	}
	for _, node := range nodes {
		if node.AgentID != "" && node.AgentID != rep.AgentID {
			return 0, fmt.Errorf("入侵节点 AgentID 与上报主体不一致: report_agent=%q node_agent=%q", rep.AgentID, node.AgentID)
		}
	}
	for i := range nodes {
		in := nodes[i]
		if in.IncidentID == "" {
			continue
		}
		sanitizeIncident(&in)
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
	s.dirty[rep.AgentID] = true
	return accepted, nil
}

// Apply 应用一批入侵节点增量（新建/追加信号/状态变化），返回处理的节点数。
func (s *incidentStore) Apply(rep *model.IncidentReport) (accepted int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	accepted, err = s.applyLocked(rep)
	if err != nil {
		return accepted, err
	}
	if s.flushInterval <= 0 && rep != nil && rep.AgentID != "" {
		if err := s.flushLocked(rep.AgentID); err != nil {
			return accepted, fmt.Errorf("刷新入侵节点快照失败 Agent=%q path=%s: %w", rep.AgentID, s.path(rep.AgentID), err)
		}
		delete(s.dirty, rep.AgentID)
	}
	return accepted, nil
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
	countIncreased := in.Count > cur.Count
	if countIncreased {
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
		if newSignal || countIncreased {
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

// closeMutationLocked applies a manual close in memory; callers hold s.mu and coordinate
// durability through the cross-snapshot commit journal.
func (s *incidentStore) closeMutationLocked(agentID, id, by, reason string, now time.Time, operationID string) (model.IntrusionNode, bool, bool) {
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
			changed := false
			if n.State != model.StateClosed {
				n.State = model.StateClosed
				n.ClosedBy = by
				n.ClosedAt = now
				n.StateReason = reason
				n.StateHistory = append(n.StateHistory, model.StateChange{State: model.StateClosed, Reason: reason, At: now})
				changed = true
			}
			if operationID != "" && s.closeOps[aid][id] != operationID {
				if s.closeOps[aid] == nil {
					s.closeOps[aid] = map[string]string{}
				}
				s.closeOps[aid][id] = operationID
				changed = true
			}
			if changed {
				s.dirty[aid] = true
			}
			return *n, true, changed
		}
	}
	return model.IntrusionNode{}, false, false
}

// Close 人工关闭入侵节点。状态与审计操作 ID 在同一原子快照内持久化；失败时回滚内存并返回错误。
func (s *incidentStore) Close(agentID, id, by, reason string, now time.Time, operationIDs ...string) (model.IntrusionNode, bool, error) {
	if now.IsZero() {
		now = time.Now()
	}
	operationID := ""
	if len(operationIDs) > 0 {
		operationID = operationIDs[0]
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
			before := *n
			oldOpID := s.closeOps[aid][id]
			wasDirty := s.dirty[aid]
			changed := false
			if n.State != model.StateClosed {
				n.State = model.StateClosed
				n.ClosedBy = by
				n.ClosedAt = now
				n.StateReason = reason
				n.StateHistory = append(n.StateHistory, model.StateChange{State: model.StateClosed, Reason: reason, At: now})
				changed = true
			}
			if operationID != "" && oldOpID != operationID {
				if s.closeOps[aid] == nil {
					s.closeOps[aid] = map[string]string{}
				}
				s.closeOps[aid][id] = operationID
				changed = true
			}
			if !changed {
				return *n, true, nil
			}
			if err := s.flushLocked(aid); err != nil {
				*n = before
				if oldOpID == "" {
					delete(s.closeOps[aid], id)
				} else {
					s.closeOps[aid][id] = oldOpID
				}
				if wasDirty {
					s.dirty[aid] = true
				} else {
					delete(s.dirty, aid)
				}
				if errors.Is(err, errDirSync) {
					// rename 已生效但目录 fsync 失败：尽力把磁盘恢复为原状态和原操作标记。
					if rollbackErr := s.flushLocked(aid); rollbackErr != nil {
						s.dirty[aid] = true
						log.Printf("[server][SECURITY] 事件关闭持久化回滚失败，需恢复核对 agent=%s incident=%s: %v", aid, id, rollbackErr)
						return model.IntrusionNode{}, false, fmt.Errorf("%w: 原始错误=%v；回滚错误=%v", errIncidentPersistenceIndeterminate, err, rollbackErr)
					} else if !wasDirty {
						delete(s.dirty, aid)
					}
				}
				return model.IntrusionNode{}, false, err
			}
			delete(s.dirty, aid)
			return *n, true, nil
		}
	}
	return model.IntrusionNode{}, false, nil
}

func (s *incidentStore) CloseOperationID(agentID, incidentID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.closeOps[agentID][incidentID]
}

// Stats 返回某主机活动/未知入侵节点数。
func (s *incidentStore) statsLocked(agentID string) (active, unknown int) {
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

func (s *incidentStore) Stats(agentID string) (active, unknown int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.statsLocked(agentID)
}
