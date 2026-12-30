package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// incidentCommitRecord is the durable commit point for the incident/host snapshot pair.
// EventCommitSeq is a server-assigned monotonic sequence; IncidentReport currently has no
// client sequence field, so it must not be interpreted as an Agent-provided sequence.
type incidentCommitRecord struct {
	AgentID                 string                 `json:"agent_id"`
	EventCommitSeq          uint64                 `json:"event_commit_seq"`
	IncidentSnapshotVersion uint64                 `json:"incident_snapshot_version"`
	HostSnapshotVersion     uint64                 `json:"host_snapshot_version"`
	IncidentSnapshotSHA256  string                 `json:"incident_snapshot_sha256,omitempty"`
	Pending                 *incidentCommitPending `json:"pending,omitempty"`
}

type incidentCommitPending struct {
	EventCommitSeq          uint64          `json:"event_commit_seq"`
	IncidentSnapshotVersion uint64          `json:"incident_snapshot_version"`
	HostSnapshotVersion     uint64          `json:"host_snapshot_version"`
	IncidentSnapshotSHA256  string          `json:"incident_snapshot_sha256"`
	HostSnapshot            json.RawMessage `json:"host_snapshot"`
}

type incidentMemoryBackup struct {
	nodes    []*model.IntrusionNode
	closeOps map[string]string
	version  uint64
	dirty    bool
}

func (s *incidentStore) backupAgentLocked(agentID string) (incidentMemoryBackup, error) {
	data, err := json.Marshal(s.nodes[agentID])
	if err != nil {
		return incidentMemoryBackup{}, err
	}
	var nodes []*model.IntrusionNode
	if err := json.Unmarshal(data, &nodes); err != nil {
		return incidentMemoryBackup{}, err
	}
	ops := make(map[string]string, len(s.closeOps[agentID]))
	for id, opID := range s.closeOps[agentID] {
		ops[id] = opID
	}
	return incidentMemoryBackup{nodes: nodes, closeOps: ops, version: s.versions[agentID], dirty: s.dirty[agentID]}, nil
}

func (s *incidentStore) restoreAgentLocked(agentID string, backup incidentMemoryBackup) {
	s.nodes[agentID] = backup.nodes
	if len(backup.closeOps) == 0 {
		delete(s.closeOps, agentID)
	} else {
		s.closeOps[agentID] = backup.closeOps
	}
	s.versions[agentID] = backup.version
	if backup.dirty {
		s.dirty[agentID] = true
	} else {
		delete(s.dirty, agentID)
	}
}

func incidentSnapshotHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *AnomalyStore) incidentCommitPath(agentID string) string {
	return filepath.Join(s.dir, "incident-commits", safeName(agentID)+".json")
}

func (s *AnomalyStore) writeIncidentCommit(record incidentCommitRecord) error {
	if record.AgentID == "" {
		return os.ErrInvalid
	}
	if err := ensurePrivateDirectory(filepath.Join(s.dir, "incident-commits"), 0o700); err != nil {
		return fmt.Errorf("创建入侵提交记录目录失败: %w", err)
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("编码入侵提交记录失败: %w", err)
	}
	write := s.writeIncidentCommitFn
	if write == nil {
		write = atomicWritePrivate
	}
	return write(s.incidentCommitPath(record.AgentID), data)
}

func (s *AnomalyStore) loadIncidentCommitRecords() error {
	dir := filepath.Join(s.dir, "incident-commits")
	if err := ensurePrivateDirectory(dir, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("读取入侵提交记录目录 %s 失败: %w", dir, err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		fileAgentID := strings.TrimSuffix(entry.Name(), ".json")
		data, err := readAgentDataFile(path, fileAgentID)
		if err != nil {
			return err
		}
		var record incidentCommitRecord
		if err := json.Unmarshal(data, &record); err != nil {
			return fmt.Errorf("解析入侵提交记录 %s 失败: %w", path, err)
		}
		if err := validateAgentDataFilename(path, record.AgentID); err != nil {
			return err
		}
		if record.EventCommitSeq != record.IncidentSnapshotVersion || record.EventCommitSeq != record.HostSnapshotVersion {
			return fmt.Errorf("入侵提交记录 %s 的提交序号与快照版本不一致，拒绝启动", path)
		}
		if record.Pending != nil {
			pending := record.Pending
			if pending.EventCommitSeq != record.EventCommitSeq+1 ||
				pending.IncidentSnapshotVersion != record.IncidentSnapshotVersion+1 ||
				pending.HostSnapshotVersion != record.HostSnapshotVersion+1 ||
				len(pending.HostSnapshot) == 0 || pending.IncidentSnapshotSHA256 == "" {
				return fmt.Errorf("入侵提交记录 %s 的 pending 版本关系无效，拒绝启动", path)
			}
			var host model.HostState
			if err := json.Unmarshal(pending.HostSnapshot, &host); err != nil || host.ID != record.AgentID ||
				host.IncidentSnapshotVersion != pending.IncidentSnapshotVersion || host.HostSnapshotVersion != pending.HostSnapshotVersion {
				return fmt.Errorf("入侵提交记录 %s 的 pending 主机快照无效，拒绝启动", path)
			}
		}
		s.incidentCommits[record.AgentID] = record
	}
	return nil
}

func (s *AnomalyStore) incidentSnapshotOnDisk(agentID string) ([]byte, error) {
	data, err := readAgentDataFile(s.inc.path(agentID), agentID)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

func (s *AnomalyStore) hostSnapshotOnDisk(agentID string) (model.HostState, bool, error) {
	data, err := readAgentDataFile(s.hostPath(agentID), agentID)
	if errors.Is(err, os.ErrNotExist) {
		return model.HostState{}, false, nil
	}
	if err != nil {
		return model.HostState{}, false, err
	}
	var host model.HostState
	if err := json.Unmarshal(data, &host); err != nil {
		return model.HostState{}, false, fmt.Errorf("解析主机快照 %s 失败: %w", s.hostPath(agentID), err)
	}
	if host.ID != agentID {
		return model.HostState{}, false, fmt.Errorf("主机快照 AgentID 不匹配: path=%s id=%q", s.hostPath(agentID), host.ID)
	}
	return host, true, nil
}

// ensureCommitBaseline installs a durable version-zero record before a new Agent's first
// incident transaction can modify either snapshot. Legacy snapshots are bootstrapped only
// when both version fields are zero; any versioned data without its record is ambiguous.
func (s *AnomalyStore) ensureCommitBaseline(agentID string) error {
	if _, ok := s.incidentCommits[agentID]; ok {
		return nil
	}
	incidentVersion := s.inc.versions[agentID]
	hostVersion := uint64(0)
	if host := s.hosts[agentID]; host != nil {
		hostVersion = host.HostSnapshotVersion
		if host.IncidentSnapshotVersion != 0 || hostVersion != 0 {
			return fmt.Errorf("Agent %q 快照已有版本但缺少提交记录，拒绝自动猜测", agentID)
		}
	}
	if incidentVersion != 0 {
		return fmt.Errorf("Agent %q 入侵快照已有版本 %d 但缺少提交记录，拒绝自动猜测", agentID, incidentVersion)
	}
	data, err := s.incidentSnapshotOnDisk(agentID)
	if err != nil {
		return err
	}
	record := incidentCommitRecord{AgentID: agentID}
	if len(data) > 0 {
		record.IncidentSnapshotSHA256 = incidentSnapshotHash(data)
	}
	if err := s.writeIncidentCommit(record); err != nil {
		return fmt.Errorf("写入 Agent %q 初始入侵提交记录失败: %w", agentID, err)
	}
	s.incidentCommits[agentID] = record
	return nil
}

// persistIncidentMutationLocked persists one already-applied incident mutation. The caller
// holds incidentApplyMu and inc.mu, and must supply a pre-mutation backup for prepare rollback.
func (s *AnomalyStore) persistIncidentMutationLocked(agentID string, backup incidentMemoryBackup) error {
	committed, ok := s.incidentCommits[agentID]
	if !ok || committed.Pending != nil {
		return fmt.Errorf("Agent %q 缺少干净的入侵提交基线", agentID)
	}
	pending := &incidentCommitPending{
		EventCommitSeq:          committed.EventCommitSeq + 1,
		IncidentSnapshotVersion: committed.IncidentSnapshotVersion + 1,
		HostSnapshotVersion:     committed.HostSnapshotVersion + 1,
	}
	s.inc.versions[agentID] = pending.IncidentSnapshotVersion
	incidentData, err := s.inc.snapshotDataLocked(agentID, pending.IncidentSnapshotVersion)
	if err != nil {
		s.inc.restoreAgentLocked(agentID, backup)
		return err
	}
	pending.IncidentSnapshotSHA256 = incidentSnapshotHash(incidentData)
	active, unknown := s.inc.statsLocked(agentID)

	s.mu.Lock()
	hostExisted := s.hosts[agentID] != nil
	oldHostDirty := s.hostDirty[agentID]
	h := s.hostLocked(agentID, time.Now())
	oldActive, oldUnknown := h.ActiveIncidents, h.UnknownIncidents
	oldIncidentVersion, oldHostVersion := h.IncidentSnapshotVersion, h.HostSnapshotVersion
	h.ActiveIncidents, h.UnknownIncidents = active, unknown
	h.IncidentSnapshotVersion = pending.IncidentSnapshotVersion
	h.HostSnapshotVersion = pending.HostSnapshotVersion
	hostData, err := json.MarshalIndent(h, "", "  ")
	s.mu.Unlock()
	if err != nil {
		s.inc.restoreAgentLocked(agentID, backup)
		s.mu.Lock()
		if hostExisted {
			h.ActiveIncidents, h.UnknownIncidents = oldActive, oldUnknown
			h.IncidentSnapshotVersion, h.HostSnapshotVersion = oldIncidentVersion, oldHostVersion
		} else {
			delete(s.hosts, agentID)
		}
		if oldHostDirty {
			s.hostDirty[agentID] = true
		} else {
			delete(s.hostDirty, agentID)
		}
		s.mu.Unlock()
		return fmt.Errorf("编码主机快照失败 Agent=%q: %w", agentID, err)
	}
	pending.HostSnapshot = append(json.RawMessage(nil), hostData...)
	record := incidentCommitRecord{
		AgentID:                 agentID,
		EventCommitSeq:          committed.EventCommitSeq,
		IncidentSnapshotVersion: committed.IncidentSnapshotVersion,
		HostSnapshotVersion:     committed.HostSnapshotVersion,
		IncidentSnapshotSHA256:  committed.IncidentSnapshotSHA256,
		Pending:                 pending,
	}
	if err := s.writeIncidentCommit(record); err != nil {
		s.inc.restoreAgentLocked(agentID, backup)
		s.mu.Lock()
		if hostExisted {
			h.ActiveIncidents, h.UnknownIncidents = oldActive, oldUnknown
			h.IncidentSnapshotVersion, h.HostSnapshotVersion = oldIncidentVersion, oldHostVersion
		} else {
			delete(s.hosts, agentID)
		}
		if oldHostDirty {
			s.hostDirty[agentID] = true
		} else {
			delete(s.hostDirty, agentID)
		}
		s.mu.Unlock()
		return fmt.Errorf("写入 Agent %q pending 提交记录失败: %w", agentID, err)
	}
	s.incidentCommits[agentID] = record
	s.inc.dirty[agentID] = true
	s.mu.Lock()
	s.hostDirty[agentID] = true
	s.mu.Unlock()
	writeIncident := s.inc.writeSnapshot
	if writeIncident == nil {
		writeIncident = atomicWritePrivate
	}
	if err := ensurePrivateDirectory(s.inc.dir, 0o755); err != nil {
		return fmt.Errorf("%w: 准备入侵快照目录失败 Agent=%q: %v", errIncidentPersistenceIndeterminate, agentID, err)
	}
	if err := writeIncident(s.inc.path(agentID), incidentData); err != nil {
		return fmt.Errorf("%w: 写入入侵快照失败 Agent=%q: %v", errIncidentPersistenceIndeterminate, agentID, err)
	}
	delete(s.inc.dirty, agentID)
	writeHost := s.writeHostSnapshot
	if writeHost == nil {
		writeHost = atomicWrite
	}
	if err := writeHost(s.hostPath(agentID), hostData); err != nil {
		s.mu.Lock()
		s.hostDirty[agentID] = true
		s.mu.Unlock()
		return fmt.Errorf("%w: 入侵节点快照已持久化，但主机统计快照失败（部分提交）Agent=%q: %v", errIncidentPersistenceIndeterminate, agentID, err)
	}
	finalRecord := incidentCommitRecord{
		AgentID:                 agentID,
		EventCommitSeq:          pending.EventCommitSeq,
		IncidentSnapshotVersion: pending.IncidentSnapshotVersion,
		HostSnapshotVersion:     pending.HostSnapshotVersion,
		IncidentSnapshotSHA256:  pending.IncidentSnapshotSHA256,
	}
	if err := s.writeIncidentCommit(finalRecord); err != nil {
		return fmt.Errorf("%w: 完成 Agent %q 提交记录失败: %v", errIncidentPersistenceIndeterminate, agentID, err)
	}
	s.incidentCommits[agentID] = finalRecord
	s.mu.Lock()
	delete(s.hostDirty, agentID)
	s.mu.Unlock()
	return nil
}

// resumeIncidentCommit finishes a prepared transaction only when the durable incident
// snapshot matches its recorded hash. If neither old nor prepared state can be proven, it
// fails closed. Startup may abort a prepared transaction only when the old incident snapshot
// is still intact; the Agent then safely retries because it never received durable ACK.
func (s *AnomalyStore) resumeIncidentCommit(agentID string, startup bool) error {
	record, ok := s.incidentCommits[agentID]
	if !ok || record.Pending == nil {
		return nil
	}
	pending := record.Pending
	diskIncident, err := s.incidentSnapshotOnDisk(agentID)
	if err != nil {
		return fmt.Errorf("读取待恢复入侵快照失败 Agent=%q: %w", agentID, err)
	}
	diskHash := ""
	if len(diskIncident) > 0 {
		diskHash = incidentSnapshotHash(diskIncident)
	}
	if diskHash != pending.IncidentSnapshotSHA256 {
		if diskHash != record.IncidentSnapshotSHA256 {
			return fmt.Errorf("Agent %q 入侵快照既不匹配已提交版本也不匹配 pending 版本，拒绝启动/继续服务", agentID)
		}
		if startup {
			host, exists, err := s.hostSnapshotOnDisk(agentID)
			if err != nil {
				return err
			}
			if exists && (host.IncidentSnapshotVersion != record.IncidentSnapshotVersion || host.HostSnapshotVersion != record.HostSnapshotVersion) {
				return fmt.Errorf("Agent %q 入侵快照仍是旧版本，但主机快照不是已提交版本，拒绝自动清除 pending", agentID)
			}
			if !exists && record.HostSnapshotVersion != 0 {
				return fmt.Errorf("Agent %q 入侵快照仍是旧版本，但已提交主机快照缺失，拒绝自动清除 pending", agentID)
			}
			if err := s.writeIncidentCommit(record); err != nil {
				return fmt.Errorf("清除未执行的 pending 提交失败 Agent=%q: %w", agentID, err)
			}
			record.Pending = nil
			s.incidentCommits[agentID] = record
			return nil
		}
		// The in-memory state may already contain this transaction even if rename did not.
		s.inc.mu.Lock()
		data, dataErr := s.inc.snapshotDataLocked(agentID, pending.IncidentSnapshotVersion)
		s.inc.mu.Unlock()
		if dataErr != nil || incidentSnapshotHash(data) != pending.IncidentSnapshotSHA256 {
			return fmt.Errorf("Agent %q pending 入侵快照无法由内存状态重建，拒绝覆盖磁盘", agentID)
		}
		write := s.inc.writeSnapshot
		if write == nil {
			write = atomicWritePrivate
		}
		if err := ensurePrivateDirectory(s.inc.dir, 0o755); err != nil {
			return err
		}
		if err := write(s.inc.path(agentID), data); err != nil {
			return fmt.Errorf("恢复 pending 入侵快照失败 Agent=%q: %w", agentID, err)
		}
	}

	host, hostExists, err := s.hostSnapshotOnDisk(agentID)
	if err != nil {
		return err
	}
	if hostExists {
		oldPair := host.IncidentSnapshotVersion == record.IncidentSnapshotVersion && host.HostSnapshotVersion == record.HostSnapshotVersion
		pendingPair := host.IncidentSnapshotVersion == pending.IncidentSnapshotVersion && host.HostSnapshotVersion == pending.HostSnapshotVersion
		if !oldPair && !pendingPair {
			return fmt.Errorf("Agent %q 主机快照版本既非已提交也非 pending 版本，拒绝自动恢复", agentID)
		}
	}
	// The incident snapshot hash proves the prepared transaction reached its first data write;
	// the corresponding host snapshot may still be absent if the process stopped between writes.
	writeHost := s.writeHostSnapshot
	if writeHost == nil {
		writeHost = atomicWrite
	}
	if err := writeHost(s.hostPath(agentID), pending.HostSnapshot); err != nil {
		return fmt.Errorf("恢复 pending 主机快照失败 Agent=%q: %w", agentID, err)
	}

	committed := incidentCommitRecord{
		AgentID:                 agentID,
		EventCommitSeq:          pending.EventCommitSeq,
		IncidentSnapshotVersion: pending.IncidentSnapshotVersion,
		HostSnapshotVersion:     pending.HostSnapshotVersion,
		IncidentSnapshotSHA256:  pending.IncidentSnapshotSHA256,
	}
	if err := s.writeIncidentCommit(committed); err != nil {
		return fmt.Errorf("完成 Agent %q 入侵提交记录失败: %w", agentID, err)
	}
	s.incidentCommits[agentID] = committed
	s.inc.mu.Lock()
	s.inc.versions[agentID] = committed.IncidentSnapshotVersion
	delete(s.inc.dirty, agentID)
	s.inc.mu.Unlock()
	var recoveredHost model.HostState
	if err := json.Unmarshal(pending.HostSnapshot, &recoveredHost); err != nil {
		return fmt.Errorf("解析已恢复的主机快照失败 Agent=%q: %w", agentID, err)
	}
	s.mu.Lock()
	s.hosts[agentID] = &recoveredHost
	delete(s.hostDirty, agentID)
	s.mu.Unlock()
	return nil
}

func (s *AnomalyStore) reconcileIncidentCommits() error {
	if err := s.loadIncidentCommitRecords(); err != nil {
		return err
	}
	agents := make(map[string]bool, len(s.hosts)+len(s.inc.versions)+len(s.incidentCommits))
	for id := range s.hosts {
		agents[id] = true
	}
	for id := range s.inc.versions {
		agents[id] = true
	}
	for id := range s.incidentCommits {
		agents[id] = true
	}
	for agentID := range agents {
		bootstrappedLegacy := false
		if _, ok := s.incidentCommits[agentID]; !ok {
			if err := s.ensureCommitBaseline(agentID); err != nil {
				return err
			}
			bootstrappedLegacy = true
		}
		if err := s.resumeIncidentCommit(agentID, true); err != nil {
			return err
		}
		record := s.incidentCommits[agentID]
		incidentData, err := s.incidentSnapshotOnDisk(agentID)
		if err != nil {
			return err
		}
		incidentHash := ""
		if len(incidentData) > 0 {
			incidentHash = incidentSnapshotHash(incidentData)
		}
		if incidentHash != record.IncidentSnapshotSHA256 || s.inc.versions[agentID] != record.IncidentSnapshotVersion {
			return fmt.Errorf("Agent %q 入侵快照与提交记录版本/摘要不一致，拒绝启动", agentID)
		}
		h, exists := s.hosts[agentID]
		if !exists {
			if record.HostSnapshotVersion != 0 {
				return fmt.Errorf("Agent %q 已提交主机快照缺失，拒绝启动", agentID)
			}
			h = &model.HostState{ID: agentID, Hostname: agentID}
			s.hosts[agentID] = h
		}
		if h.IncidentSnapshotVersion != record.IncidentSnapshotVersion || h.HostSnapshotVersion != record.HostSnapshotVersion {
			return fmt.Errorf("Agent %q 主机快照版本与提交记录不一致，拒绝启动", agentID)
		}
		active, unknown := s.inc.Stats(agentID)
		if h.ActiveIncidents != active || h.UnknownIncidents != unknown {
			if !bootstrappedLegacy {
				return fmt.Errorf("Agent %q 主机快照中的权威入侵统计与 incident Store 不一致，拒绝启动", agentID)
			}
			h.ActiveIncidents, h.UnknownIncidents = active, unknown
			s.mu.Lock()
			if err := s.flushHostLocked(agentID); err != nil {
				s.mu.Unlock()
				return fmt.Errorf("启动时重建 Agent %q 权威入侵统计失败: %w", agentID, err)
			}
			s.mu.Unlock()
		}
	}
	return nil
}
