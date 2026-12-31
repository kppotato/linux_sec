package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

const (
	anomalyMaxPerAgent = 200
	anomalyResolvedTTL = 30 * 24 * time.Hour
	anomalySeenIDsMax  = 300
)

// anomalyFile 单台主机的异常记录文件内容。
type anomalyFile struct {
	AgentID      string                 `json:"agent_id,omitempty"`
	Records      []*model.AnomalyRecord `json:"records"`
	SeenEventIDs []string               `json:"seen_event_ids,omitempty"`
}

// AnomalyStore 异常优先存储：每台主机一个状态文件 + 一个异常记录文件，
// 心跳只更新主机状态，异常上报只追加/更新该主机的异常记录，写入量为 KB 级。
type AnomalyStore struct {
	mu                    sync.RWMutex
	incidentApplyMu       sync.Mutex // 串行化 incident 持久化与关闭后的主机统计同步
	dir                   string
	hosts                 map[string]*model.HostState
	hostDirty             map[string]bool // 主机统计快照待重试的 Agent
	writeHostSnapshot     func(path string, data []byte) error
	files                 map[string]*anomalyFile
	inc                   *incidentStore
	incidentCommits       map[string]incidentCommitRecord
	writeIncidentCommitFn func(path string, data []byte) error
	online                time.Duration
	// audit 为可选的安全审计日志：序号跟踪降级等完整性事件写入哈希链审计记录。
	audit *AuditLog
}

// SetAuditLog 绑定安全审计日志（服务端启动时调用）；未绑定时仅输出告警日志。
func (s *AnomalyStore) SetAuditLog(a *AuditLog) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.audit = a
	s.mu.Unlock()
}

// writeSeqAudit 写入完整性相关安全审计记录；失败仅告警，不影响业务提交。
func (s *AnomalyStore) writeSeqAudit(ev AuditEvent) {
	if s == nil {
		return
	}
	s.mu.RLock()
	a := s.audit
	s.mu.RUnlock()
	if a == nil {
		warnSecurity("序号跟踪降级未写入安全审计（审计日志未绑定）: %s %s", ev.Target, ev.After)
		return
	}
	writeAudit(a, ev)
}

// NewAnomalyStore 打开/初始化异常存储。
func NewAnomalyStore(dir string, onlineWindow time.Duration) (*AnomalyStore, error) {
	if onlineWindow <= 0 {
		onlineWindow = 15 * time.Minute
	}
	if err := ensurePrivateDirectory(dir, 0o700); err != nil {
		return nil, fmt.Errorf("服务端数据目录不安全: %w", err)
	}
	for _, sub := range []string{"hosts", "anomalies", "incidents"} {
		if err := ensurePrivateDirectory(filepath.Join(dir, sub), 0o755); err != nil {
			return nil, err
		}
	}
	// Durable incident transactions are coordinated with host snapshots and their commit journal;
	// do not let a background writer persist an incident snapshot outside that protocol.
	inc, err := newIncidentStoreWithInterval(filepath.Join(dir, "incidents"), 0)
	if err != nil {
		return nil, err
	}
	s := &AnomalyStore{
		dir:                   dir,
		hosts:                 map[string]*model.HostState{},
		hostDirty:             map[string]bool{},
		writeHostSnapshot:     atomicWrite,
		files:                 map[string]*anomalyFile{},
		inc:                   inc,
		incidentCommits:       map[string]incidentCommitRecord{},
		writeIncidentCommitFn: atomicWritePrivate,
		online:                onlineWindow,
	}
	if err := s.load(); err != nil {
		if shutdownErr := inc.Shutdown(); shutdownErr != nil {
			err = errors.Join(err, fmt.Errorf("关闭入侵节点存储失败: %w", shutdownErr))
		}
		return nil, fmt.Errorf("加载服务端主机/异常数据失败: %w", err)
	}
	if err := s.reconcileIncidentCommits(); err != nil {
		if shutdownErr := inc.Shutdown(); shutdownErr != nil {
			err = errors.Join(err, fmt.Errorf("关闭入侵节点存储失败: %w", shutdownErr))
		}
		return nil, fmt.Errorf("入侵/主机快照提交恢复校验失败，拒绝启动: %w", err)
	}
	return s, nil
}

func (s *AnomalyStore) hostPath(id string) string {
	return filepath.Join(s.dir, "hosts", safeName(id)+".json")
}

func (s *AnomalyStore) anomalyPath(id string) string {
	return filepath.Join(s.dir, "anomalies", safeName(id)+".json")
}

func (s *AnomalyStore) load() error {
	hostDir := filepath.Join(s.dir, "hosts")
	hostEntries, err := os.ReadDir(hostDir)
	if err != nil {
		return fmt.Errorf("读取主机状态目录 %s 失败: %w", hostDir, err)
	}
	for _, e := range hostEntries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(hostDir, e.Name())
		fileAgentID := strings.TrimSuffix(e.Name(), ".json")
		data, err := readAgentDataFile(path, fileAgentID)
		if err != nil {
			return err
		}
		var h model.HostState
		if err := json.Unmarshal(data, &h); err != nil {
			return fmt.Errorf("解析主机状态文件 %s (Agent %q) 失败: %w", path, fileAgentID, err)
		}
		if h.ID == "" {
			return fmt.Errorf("主机状态文件 %s (Agent %q) 缺少内部 ID", path, fileAgentID)
		}
		if err := validateAgentDataFilename(path, h.ID); err != nil {
			return err
		}
		s.hosts[h.ID] = &h
	}

	anomalyDir := filepath.Join(s.dir, "anomalies")
	anomalyEntries, err := os.ReadDir(anomalyDir)
	if err != nil {
		return fmt.Errorf("读取异常记录目录 %s 失败: %w", anomalyDir, err)
	}
	for _, e := range anomalyEntries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(anomalyDir, e.Name())
		fileAgentID := strings.TrimSuffix(e.Name(), ".json")
		data, err := readAgentDataFile(path, fileAgentID)
		if err != nil {
			return err
		}
		if err := validateDataJSONArrays(path, fileAgentID, data, "records"); err != nil {
			return err
		}
		var f anomalyFile
		if err := json.Unmarshal(data, &f); err != nil {
			return fmt.Errorf("解析异常记录文件 %s (Agent %q) 失败: %w", path, fileAgentID, err)
		}
		// 兼容早期格式：AgentID 可从文件记录恢复；完全缺失时只能使用安全文件名。
		agentID := f.AgentID
		if agentID == "" {
			for _, r := range f.Records {
				if r != nil && r.AgentID != "" {
					agentID = r.AgentID
					break
				}
			}
		}
		if agentID == "" {
			agentID = fileAgentID
		}
		if err := validateAgentDataFilename(path, agentID); err != nil {
			return err
		}
		for i, r := range f.Records {
			if r == nil {
				return fmt.Errorf("异常记录文件 %s (Agent %q) 第 %d 条记录为空", path, agentID, i)
			}
			if r.AgentID != "" && r.AgentID != agentID {
				return fmt.Errorf("异常记录文件 %s (Agent %q) 内部记录 AgentID 不匹配: %q", path, agentID, r.AgentID)
			}
		}
		f.AgentID = agentID
		s.files[agentID] = &f
	}
	return nil
}

func (s *AnomalyStore) fileLocked(agentID string) *anomalyFile {
	f, ok := s.files[agentID]
	if !ok {
		f = &anomalyFile{}
		s.files[agentID] = f
	}
	return f
}

func (s *AnomalyStore) hostLocked(agentID string, now time.Time) *model.HostState {
	h, ok := s.hosts[agentID]
	if !ok {
		h = &model.HostState{ID: agentID, Hostname: agentID, FirstSeen: now, LastSeen: now}
		s.hosts[agentID] = h
	}
	return h
}

func (s *AnomalyStore) flushHostLocked(agentID string) error {
	h := s.hosts[agentID]
	if h == nil {
		delete(s.hostDirty, agentID)
		return nil
	}
	if s.hostDirty == nil {
		s.hostDirty = map[string]bool{}
	}
	path := s.hostPath(agentID)
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		s.hostDirty[agentID] = true
		return fmt.Errorf("编码主机统计快照失败 Agent=%q path=%s: %w", agentID, path, err)
	}
	write := s.writeHostSnapshot
	if write == nil {
		write = atomicWrite
	}
	if err := write(path, data); err != nil {
		s.hostDirty[agentID] = true
		return fmt.Errorf("写入主机统计快照失败 Agent=%q path=%s: %w", agentID, path, err)
	}
	delete(s.hostDirty, agentID)
	return nil
}

func (s *AnomalyStore) flushDirtyHostsLocked() error {
	var errs []error
	for agentID := range s.hostDirty {
		if err := s.flushHostLocked(agentID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *AnomalyStore) flushFileLocked(agentID string) error {
	f := s.files[agentID]
	if f == nil {
		return nil
	}
	f.AgentID = agentID
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(s.anomalyPath(agentID), data)
}

// bindHostMachineID 将 Agent 身份与主机身份（machine-id）绑定：
//   - 首次上报绑定并持久化；
//   - 后续不一致时标记 mismatch 并拒绝更新（fail-closed），避免 Token 被挪用到其他主机；
//   - 空 machine-id（旧 Agent/无法读取）不参与绑定，保持兼容但显式标记 unbound。
func bindHostMachineID(h *model.HostState, machineID string) error {
	mid := strings.TrimSpace(machineID)
	if h == nil {
		return nil
	}
	if mid == "" {
		if h.IdentityState == "" {
			h.IdentityState = "unbound"
		}
		return nil
	}
	if h.MachineID == "" {
		h.MachineID = mid
		h.IdentityState = "bound"
		return nil
	}
	if h.MachineID != mid {
		h.IdentityState = "mismatch"
		return fmt.Errorf("主机身份不匹配：上报 machine_id 与已绑定值不一致，拒绝更新（需管理员核对并重新绑定）")
	}
	h.IdentityState = "bound"
	return nil
}

// ApplyHeartbeat 更新主机在线状态与摘要（不产生异常记录）。
func (s *AnomalyStore) ApplyHeartbeat(hb *model.Heartbeat) error {
	if hb == nil || hb.AgentID == "" {
		return fmt.Errorf("无效心跳：缺少 agent_id")
	}
	s.incidentApplyMu.Lock()
	defer s.incidentApplyMu.Unlock()
	if err := s.resumeIncidentCommit(hb.AgentID, false); err != nil {
		return fmt.Errorf("该 Agent 有未完成的入侵快照提交，拒绝覆盖主机状态: %w", err)
	}
	activeIncidents, unknownIncidents := 0, 0
	if s.inc != nil {
		activeIncidents, unknownIncidents = s.inc.Stats(hb.AgentID)
	}
	now := hb.SentAt
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hostLocked(hb.AgentID, now)
	if err := bindHostMachineID(h, hb.System.MachineID); err != nil {
		_ = s.flushHostLocked(hb.AgentID)
		return err
	}
	if hb.Hostname != "" {
		h.Hostname = hb.Hostname
	}
	h.AgentVersion = hb.AgentVersion
	h.Tags = hb.Tags
	if hb.Runtime.Type != "" {
		h.Runtime = hb.Runtime
	}
	if hb.System.Hostname != "" || hb.System.OS != "" {
		h.System = hb.System
	}
	if h.System.Hostname == "" {
		h.System.Hostname = h.Hostname
	}
	h.Score = hb.Score
	h.Grade = hb.Grade
	h.Summary = hb.Summary
	h.ReportedActiveIncidents = hb.ActiveIncidents
	h.ReportedUnknownIncidents = hb.UnknownIncidents
	h.ActiveIncidents = activeIncidents
	h.UnknownIncidents = unknownIncidents
	if hb.CollectStatus != nil {
		cs := *hb.CollectStatus
		h.CollectStatus = &cs
		h.CollectDegraded = cs.DegradedNow() || cs.AuditSource.State == "unavailable" || cs.FileSource.State == "unavailable" || cs.NetworkSource.State == "unavailable"
	}
	h.LastSeen = now
	recv := time.Now()
	h.ServerReceivedAt = recv
	if !hb.SentAt.IsZero() {
		h.ClockSkewSec = int64(recv.Sub(hb.SentAt).Seconds())
	}
	return s.flushHostLocked(hb.AgentID)
}

// ApplyAgentHealthBeacon 更新主机上的 Agent 自身安全状态（独立轻量健康通道）。
// 不修改主上报统计与异常/入侵计数，只保留最后自检结果与服务端接收时间。
func (s *AnomalyStore) ApplyAgentHealthBeacon(b *model.AgentHealthBeacon) error {
	if b == nil || strings.TrimSpace(b.AgentID) == "" {
		return fmt.Errorf("无效健康上报：缺少 agent_id")
	}
	s.incidentApplyMu.Lock()
	defer s.incidentApplyMu.Unlock()
	if err := s.resumeIncidentCommit(b.AgentID, false); err != nil {
		return fmt.Errorf("该 Agent 有未完成的入侵快照提交，拒绝更新自身健康状态: %w", err)
	}
	now := b.SentAt
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hostLocked(b.AgentID, now)
	recv := time.Now()
	h.ServerReceivedAt = recv
	if !b.SentAt.IsZero() {
		h.ClockSkewSec = int64(recv.Sub(b.SentAt).Seconds())
	}
	if b.Self != nil {
		self := *b.Self
		self.DegradedModules = append([]string(nil), b.Self.DegradedModules...)
		h.SelfHealth = &self
		h.LastSelfHealthAt = recv
	}
	if h.CollectStatus == nil && (b.CollectHealth != "" || b.CollectConfidence != "") {
		h.CollectStatus = &model.CollectStatus{Health: b.CollectHealth, Confidence: b.CollectConfidence, HealthReasons: append([]string(nil), b.HealthReasons...)}
	} else if h.CollectStatus != nil {
		if b.CollectHealth != "" {
			h.CollectStatus.Health = b.CollectHealth
		}
		if b.CollectConfidence != "" {
			h.CollectStatus.Confidence = b.CollectConfidence
		}
		if len(b.HealthReasons) > 0 {
			h.CollectStatus.HealthReasons = append([]string(nil), b.HealthReasons...)
		}
	}
	return s.flushHostLocked(b.AgentID)
}

// ApplyIncidents 以 pending journal → 入侵快照 → 主机快照 → committed journal 的顺序提交。
// durable ACK 只在提交记录和两份快照都可证明一致后返回；任何中间错误都要求重试/启动恢复。
func (s *AnomalyStore) ApplyIncidents(rep *model.IncidentReport) (accepted int, err error) {
	if rep == nil || rep.AgentID == "" {
		return 0, fmt.Errorf("无效入侵上报：缺少 agent_id")
	}
	s.incidentApplyMu.Lock()
	defer s.incidentApplyMu.Unlock()
	if s.inc == nil {
		return 0, fmt.Errorf("incident store not initialized")
	}
	if err := s.resumeIncidentCommit(rep.AgentID, false); err != nil {
		return 0, fmt.Errorf("恢复此前未完成的入侵提交失败: %w", err)
	}
	if err := s.ensureCommitBaseline(rep.AgentID); err != nil {
		return 0, err
	}

	s.inc.mu.Lock()
	defer s.inc.mu.Unlock()
	backup, err := s.inc.backupAgentLocked(rep.AgentID)
	if err != nil {
		return 0, fmt.Errorf("备份 Agent 入侵内存状态失败: %w", err)
	}
	accepted, err = s.inc.applyLocked(rep)
	if err != nil {
		return accepted, err
	}
	if err := s.persistIncidentMutationLocked(rep.AgentID, backup, rep); err != nil {
		return accepted, err
	}
	return accepted, nil
}

// Flush 恢复 pending 提交后，再重试剩余待写入的入侵节点和主机快照。
func (s *AnomalyStore) Flush() error {
	s.incidentApplyMu.Lock()
	defer s.incidentApplyMu.Unlock()
	var errs []error
	for agentID := range s.incidentCommits {
		if err := s.resumeIncidentCommit(agentID, false); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if s.inc != nil {
		if err := s.inc.Flush(); err != nil {
			errs = append(errs, err)
		}
	}
	s.mu.Lock()
	err := s.flushDirtyHostsLocked()
	s.mu.Unlock()
	if err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Close 停止后台刷盘并重试落盘所有剩余数据；最终持久化失败会返回错误。
func (s *AnomalyStore) Close() error {
	s.incidentApplyMu.Lock()
	defer s.incidentApplyMu.Unlock()
	var errs []error
	for agentID := range s.incidentCommits {
		if err := s.resumeIncidentCommit(agentID, false); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 && s.inc != nil {
		if err := s.inc.Shutdown(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		s.mu.Lock()
		err := s.flushDirtyHostsLocked()
		s.mu.Unlock()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ListIncidents 跨主机查询入侵节点。
func (s *AnomalyStore) ListIncidents(agentID, state, severity, query string, limit int) []model.IntrusionNode {
	if s.inc == nil {
		return nil
	}
	return s.inc.List(agentID, state, severity, query, limit)
}

// GetIncident 查询单个入侵节点。
func (s *AnomalyStore) GetIncident(agentID, id string) (model.IntrusionNode, bool) {
	if s.inc == nil {
		return model.IntrusionNode{}, false
	}
	return s.inc.Get(agentID, id)
}

func (s *AnomalyStore) CloseOperationID(agentID, incidentID string) string {
	if s == nil || s.inc == nil {
		return ""
	}
	return s.inc.CloseOperationID(agentID, incidentID)
}

// CloseIncident 人工关闭入侵节点。关闭状态、主机统计与提交序号采用同一恢复协议。
func (s *AnomalyStore) CloseIncident(agentID, id, by, reason string, operationIDs ...string) (model.IntrusionNode, bool, error) {
	s.incidentApplyMu.Lock()
	defer s.incidentApplyMu.Unlock()
	if s.inc == nil {
		return model.IntrusionNode{}, false, errors.New("入侵节点存储不可用")
	}
	before, found := s.inc.Get(agentID, id)
	if !found {
		return model.IntrusionNode{}, false, nil
	}
	transactionAgent := before.AgentID
	if err := s.resumeIncidentCommit(transactionAgent, false); err != nil {
		return model.IntrusionNode{}, false, fmt.Errorf("恢复此前未完成的入侵提交失败: %w", err)
	}
	if err := s.ensureCommitBaseline(transactionAgent); err != nil {
		return model.IntrusionNode{}, false, err
	}
	operationID := ""
	if len(operationIDs) > 0 {
		operationID = operationIDs[0]
	}
	s.inc.mu.Lock()
	defer s.inc.mu.Unlock()
	backup, err := s.inc.backupAgentLocked(transactionAgent)
	if err != nil {
		return model.IntrusionNode{}, false, fmt.Errorf("备份 Agent 入侵内存状态失败: %w", err)
	}
	n, ok, changed := s.inc.closeMutationLocked(transactionAgent, id, by, reason, time.Now(), operationID)
	if !ok || !changed {
		return n, ok, nil
	}
	if err := s.persistIncidentMutationLocked(transactionAgent, backup, nil); err != nil {
		return model.IntrusionNode{}, true, err
	}
	return n, true, nil
}

// ApplyAnomalies 应用异常事件（open/resolve），按 event_id 幂等去重。
func (s *AnomalyStore) ApplyAnomalies(rep *model.AnomalyReport) (accepted int, err error) {
	if rep == nil || rep.AgentID == "" {
		return 0, fmt.Errorf("无效异常上报：缺少 agent_id")
	}
	s.incidentApplyMu.Lock()
	defer s.incidentApplyMu.Unlock()
	if err := s.resumeIncidentCommit(rep.AgentID, false); err != nil {
		return 0, fmt.Errorf("该 Agent 有未完成的入侵快照提交，拒绝写入主机快照: %w", err)
	}
	now := rep.SentAt
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	h := s.hostLocked(rep.AgentID, now)
	h.LastSeen = now
	recv := time.Now()
	h.ServerReceivedAt = recv
	if !rep.SentAt.IsZero() {
		h.ClockSkewSec = int64(recv.Sub(rep.SentAt).Seconds())
	}
	f := s.fileLocked(rep.AgentID)
	seen := make(map[string]bool, len(f.SeenEventIDs))
	for _, id := range f.SeenEventIDs {
		seen[id] = true
	}

	for _, ev := range rep.Events {
		if ev.EventID != "" {
			if seen[ev.EventID] {
				continue // 重复投递（重试/补发），幂等忽略
			}
			seen[ev.EventID] = true
			f.SeenEventIDs = append(f.SeenEventIDs, ev.EventID)
		}
		first := ev.FirstSeen
		if first.IsZero() {
			first = now
		}
		last := ev.LastSeen
		if last.IsZero() {
			last = now
		}
		count := ev.Count
		if count <= 0 {
			count = 1
		}
		switch ev.Action {
		case "resolve":
			found := false
			for _, r := range f.Records {
				if r.Fingerprint == ev.Fingerprint && r.Status == "active" {
					r.Status = "resolved"
					r.State = model.StateClosed
					r.ResolvedAt = now
					if last.After(r.LastSeen) {
						r.LastSeen = last
					}
					found = true
					break
				}
			}
			if !found {
				rec := recordFromEvent(rep.AgentID, ev, "resolved", first, last, count, now)
				f.Records = append(f.Records, rec)
			}
		default: // open
			var active *model.AnomalyRecord
			for _, r := range f.Records {
				if r.Fingerprint == ev.Fingerprint && r.Status == "active" {
					active = r
					break
				}
			}
			if active != nil {
				if last.After(active.LastSeen) {
					active.LastSeen = last
				}
				if count > active.Count {
					active.Count = count
				}
				if ev.Detail != "" {
					active.Detail = ev.Detail
				}
			} else {
				rec := recordFromEvent(rep.AgentID, ev, "active", first, last, count, time.Time{})
				f.Records = append(f.Records, rec)
			}
		}
		accepted++
	}
	if len(f.SeenEventIDs) > anomalySeenIDsMax {
		f.SeenEventIDs = f.SeenEventIDs[len(f.SeenEventIDs)-anomalySeenIDsMax:]
	}
	f.Records = pruneRecords(f.Records, now)
	s.recomputeHostLocked(h, f.Records)
	if err := s.flushFileLocked(rep.AgentID); err != nil {
		return accepted, err
	}
	if err := s.flushHostLocked(rep.AgentID); err != nil {
		return accepted, err
	}
	return accepted, nil
}

func recordFromEvent(agentID string, ev model.AnomalyEvent, status string, first, last time.Time, count int, resolvedAt time.Time) *model.AnomalyRecord {
	kind := ev.Kind
	if kind == "" {
		kind = "finding"
	}
	state := model.StateOpen
	if status == "resolved" {
		state = model.StateClosed
	}
	rec := &model.AnomalyRecord{
		EventID:        ev.EventID,
		Fingerprint:    ev.Fingerprint,
		IncidentID:     ev.IncidentID,
		CorrelationKey: ev.CorrelationKey,
		AgentID:        agentID,
		Status:         status,
		State:          state,
		Kind:           kind,
		Rule:           ev.Rule,
		Check:          ev.Check,
		Severity:       ev.Severity,
		Score:          ev.Score,
		Title:          ev.Title,
		Target:         ev.Target,
		Detail:         ev.Detail,
		Advice:         ev.Advice,
		MITRE:          ev.MITRE,
		Chain:          ev.Chain,
		Container:      ev.Container,
		FirstSeen:      first,
		LastSeen:       last,
		ResolvedAt:     resolvedAt,
		Count:          count,
	}
	rec.Compromised = isCompromiseSignal(rec)
	return rec
}

// isCompromiseSignal 判断该异常是否属于“疑似被控制”信号（行为事件、后门账号、特权容器等）。
func isCompromiseSignal(r *model.AnomalyRecord) bool {
	if r == nil {
		return false
	}
	if r.Check == "behavior" {
		return true
	}
	title := r.Title
	for _, kw := range []string{
		"后门", "反弹 Shell", "挖矿", "特权模式", "docker.sock", "内存马", "无文件",
		"已删除", "LD_PRELOAD", "Rootkit", "内核模块", "隐藏", "UID 0", "非法", "未授权",
	} {
		if strings.Contains(title, kw) {
			return true
		}
	}
	return false
}

// pruneRecords 限制每台主机异常记录数量（优先保留活动异常，先淘汰最老的已恢复记录），
// 并清理超过 TTL 的已恢复记录。
func pruneRecords(recs []*model.AnomalyRecord, now time.Time) []*model.AnomalyRecord {
	// 清理过期已恢复记录。
	kept := recs[:0]
	for _, r := range recs {
		if r.Status == "resolved" && !r.ResolvedAt.IsZero() && now.Sub(r.ResolvedAt) > anomalyResolvedTTL {
			continue
		}
		kept = append(kept, r)
	}
	recs = kept
	if len(recs) <= anomalyMaxPerAgent {
		return recs
	}
	// 超限：按“已恢复优先、最旧优先”淘汰。
	drop := map[*model.AnomalyRecord]bool{}
	excess := len(recs) - anomalyMaxPerAgent
	order := make([]*model.AnomalyRecord, len(recs))
	copy(order, recs)
	sort.SliceStable(order, func(i, j int) bool {
		ri, rj := order[i], order[j]
		if (ri.Status == "resolved") != (rj.Status == "resolved") {
			return ri.Status == "resolved"
		}
		return ri.LastSeen.Before(rj.LastSeen)
	})
	for i := 0; i < excess && i < len(order); i++ {
		drop[order[i]] = true
	}
	out := make([]*model.AnomalyRecord, 0, len(recs)-excess)
	for _, r := range recs {
		if !drop[r] {
			out = append(out, r)
		}
	}
	return out
}

func (s *AnomalyStore) recomputeHostLocked(h *model.HostState, recs []*model.AnomalyRecord) {
	active, resolved, critical := 0, 0, 0
	var reasons []string
	seen := map[string]bool{}
	for _, r := range recs {
		if r.Status == "active" {
			active++
			if r.Severity == model.Critical {
				critical++
			}
			if r.Compromised && len(reasons) < 4 && !seen[r.Title] {
				seen[r.Title] = true
				reasons = append(reasons, r.Title)
			}
		} else {
			resolved++
		}
	}
	h.ActiveAnomalies = active
	h.ResolvedAnomalies = resolved
	h.CriticalAnomalies = critical
	h.Compromised = len(reasons) > 0
	h.CompromiseReasons = reasons
}

// GetHost 返回主机状态与异常记录（活动优先、严重度优先）。
func (s *AnomalyStore) GetHost(id string) (model.HostState, []model.AnomalyRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h, ok := s.hosts[id]
	if !ok {
		return model.HostState{}, nil, false
	}
	cp := *h
	cp.Online = time.Since(cp.LastSeen) <= s.online
	f := s.files[id]
	var recs []model.AnomalyRecord
	if f != nil {
		for _, r := range f.Records {
			rc := *r
			rc.Hostname = cp.Hostname
			recs = append(recs, rc)
		}
	}
	sortRecords(recs)
	return cp, recs, true
}

// ListHosts 返回全部主机（疑似被控制 → 活动异常多 → 最近上报）。
func (s *AnomalyStore) ListHosts() []model.HostState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hostsLocked()
}

func (s *AnomalyStore) hostsLocked() []model.HostState {
	now := time.Now()
	out := make([]model.HostState, 0, len(s.hosts))
	for _, h := range s.hosts {
		cp := *h
		cp.Online = now.Sub(cp.LastSeen) <= s.online
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Compromised != out[j].Compromised {
			return out[i].Compromised
		}
		if out[i].ActiveAnomalies != out[j].ActiveAnomalies {
			return out[i].ActiveAnomalies > out[j].ActiveAnomalies
		}
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Overview 异常优先总览：主机摘要 + 活动异常列表。
func (s *AnomalyStore) Overview() model.AnomalyOverview {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hosts := s.hostsLocked()
	ov := model.AnomalyOverview{
		HostsTotal:     len(hosts),
		SeverityCounts: map[string]int{},
		Hosts:          hosts,
		GeneratedAt:    time.Now(),
	}
	for _, h := range hosts {
		if h.Online {
			ov.HostsOnline++
		} else {
			ov.HostsOffline++
		}
		if h.Compromised {
			ov.HostsCompromised++
		}
		if h.ActiveAnomalies > 0 {
			ov.HostsAtRisk++
		}
		ov.ResolvedAnomalies += h.ResolvedAnomalies
	}
	var active []model.AnomalyRecord
	for id, f := range s.files {
		hostname := id
		if h, ok := s.hosts[id]; ok {
			hostname = h.Hostname
		}
		for _, r := range f.Records {
			if r.Status != "active" {
				continue
			}
			rc := *r
			rc.Hostname = hostname
			active = append(active, rc)
			ov.SeverityCounts[string(rc.Severity)]++
		}
	}
	sortRecords(active)
	ov.ActiveAnomalies = len(active)
	if len(active) > 300 {
		active = active[:300]
	}
	ov.Active = active
	return ov
}

// ListAnomalies 跨主机检索异常记录。
func (s *AnomalyStore) ListAnomalies(status, severity, agentID, query string, limit int) []model.AnomalyRecord {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := strings.ToLower(strings.TrimSpace(query))
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []model.AnomalyRecord
	for id, f := range s.files {
		if agentID != "" && id != agentID {
			continue
		}
		hostname := id
		if h, ok := s.hosts[id]; ok {
			hostname = h.Hostname
		}
		for _, r := range f.Records {
			if status != "" && r.Status != status {
				continue
			}
			if severity != "" && string(r.Severity) != strings.ToLower(severity) {
				continue
			}
			rc := *r
			rc.Hostname = hostname
			if q != "" && !strings.Contains(strings.ToLower(rc.Title+rc.Target+rc.Detail+rc.Rule+rc.Hostname), q) {
				continue
			}
			out = append(out, rc)
		}
	}
	sortRecords(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// sortRecords 排序：活动优先 → 严重度（critical 在前）→ 最近时间倒序。
func sortRecords(recs []model.AnomalyRecord) {
	sort.SliceStable(recs, func(i, j int) bool {
		if (recs[i].Status == "active") != (recs[j].Status == "active") {
			return recs[i].Status == "active"
		}
		if recs[i].Severity.Order() != recs[j].Severity.Order() {
			return recs[i].Severity.Order() < recs[j].Severity.Order()
		}
		if !recs[i].LastSeen.Equal(recs[j].LastSeen) {
			return recs[i].LastSeen.After(recs[j].LastSeen)
		}
		return recs[i].Title < recs[j].Title
	})
}
