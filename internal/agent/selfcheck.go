package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// Agent 自身安全自检：二进制/配置完整性基线、重启次数、状态目录权限/类型、
// 上报连续失败与关键模块降级。边界：本地哈希基线无法抵抗可同时修改二进制与状态文件的本机 root，
// 因此状态随采集健康上报，并通过独立轻量健康通道同步到服务端保留最后自检结果。

const (
	selfStateFileName      = "agent-self-state.json"
	selfBinaryMaxBytes     = 64 << 20
	selfConfigMaxBytes     = 4 << 20
	selfUploadBlockedAfter = 3
	selfDefaultInterval    = 60 * time.Second
)

type selfMonitorState struct {
	AgentInstanceID        string    `json:"agent_instance_id,omitempty"`
	BinaryBaselineSHA256   string    `json:"binary_baseline_sha256,omitempty"`
	ConfigBaselineSHA256   string    `json:"config_baseline_sha256,omitempty"`
	RestartCount           int       `json:"restart_count,omitempty"`
	LastRestartAt          time.Time `json:"last_restart_at,omitempty"`
	LastAlertedBinary      string    `json:"last_alerted_binary,omitempty"`
	LastAlertedConfig      string    `json:"last_alerted_config,omitempty"`
	LastAlertedStateDir    string    `json:"last_alerted_state_dir,omitempty"`
	LastObservedInstanceID string    `json:"last_observed_instance_id,omitempty"`
}

type selfMonitor struct {
	stateDir   string
	agentID    string
	binaryPath string
	configPath string
	interval   time.Duration

	mu              sync.Mutex
	lastCheck       time.Time
	state           model.SelfHealth
	persisted       selfMonitorState
	loaded          bool
	startTime       uint64
	configVersion   int
	configSignature string
	configDigest    string
}

// SetConfigTrust 注入启动时配置信任校验结果（版本、签名状态、摘要），随自身健康状态上报。
func (m *selfMonitor) SetConfigTrust(version int, signature, digest string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configVersion = version
	m.configSignature = signature
	m.configDigest = digest
}

func newSelfMonitor(stateDir, agentID, binaryPath, configPath string, interval time.Duration) *selfMonitor {
	if interval <= 0 {
		interval = selfDefaultInterval
	}
	if binaryPath == "" {
		if exe, err := os.Executable(); err == nil {
			binaryPath = exe
		}
	}
	return &selfMonitor{
		stateDir:   stateDir,
		agentID:    agentID,
		binaryPath: binaryPath,
		configPath: configPath,
		interval:   interval,
		state:      model.SelfHealth{State: "unknown", BinaryState: "unknown", ConfigState: "unknown", StateDirState: "unknown", UploadState: "unknown"},
	}
}

type uploadSnapshot struct {
	State        string
	Failures     int
	LastSuccess  time.Time
	LastError    string
	LastFailures int
}

// uploadTracker 统计主上报链路连续失败次数，用于识别"上报阻断"。
type uploadTracker struct {
	mu          sync.Mutex
	consecutive int
	lastSuccess time.Time
	lastError   string
}

func (u *uploadTracker) RecordSuccess(now time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.consecutive = 0
	u.lastSuccess = now
	u.lastError = ""
}

func (u *uploadTracker) RecordFailure(now time.Time, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.consecutive++
	if err != nil {
		u.lastError = shortErr(err)
	}
}

func (u *uploadTracker) Snapshot() uploadSnapshot {
	u.mu.Lock()
	defer u.mu.Unlock()
	st := "ok"
	switch {
	case u.consecutive >= selfUploadBlockedAfter:
		st = "blocked"
	case u.consecutive > 0:
		st = "failing"
	}
	return uploadSnapshot{State: st, Failures: u.consecutive, LastSuccess: u.lastSuccess, LastError: u.lastError}
}

func (m *selfMonitor) Observe(now time.Time, instanceID string, up uploadSnapshot, degradedModules []string) (model.SelfHealth, []model.BehaviorEvent) {
	if m == nil {
		return model.SelfHealth{State: "unknown", Reason: "自身安全监控未初始化"}, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	if !m.lastCheck.IsZero() && now.Sub(m.lastCheck) < m.interval {
		return m.state, nil
	}
	m.lastCheck = now
	if !m.loaded {
		m.persisted = m.loadState()
		m.loaded = true
	}
	st := model.SelfHealth{
		AgentInstanceID:      instanceID,
		ProcessStartTime:     m.startTime,
		BinaryPath:           m.binaryPath,
		ConfigPath:           m.configPath,
		ConfigVersion:        m.configVersion,
		ConfigSignature:      m.configSignature,
		ConfigDigest:         m.configDigest,
		LastCheckAt:          now,
		DegradedModules:      append([]string(nil), degradedModules...),
		BinaryBaselineSHA256: m.persisted.BinaryBaselineSHA256,
		ConfigBaselineSHA256: m.persisted.ConfigBaselineSHA256,
		RestartCount:         m.persisted.RestartCount,
		LastRestartAt:        m.persisted.LastRestartAt,
	}
	var events []model.BehaviorEvent

	// 重启检测：Agent 实例 ID 变化即进程重启（首次运行不计数）。
	if m.persisted.LastObservedInstanceID != "" && instanceID != "" && m.persisted.LastObservedInstanceID != instanceID {
		m.persisted.RestartCount++
		m.persisted.LastRestartAt = now
		st.RestartCount = m.persisted.RestartCount
		st.LastRestartAt = now
	}
	if instanceID != "" {
		m.persisted.LastObservedInstanceID = instanceID
	}

	// 二进制完整性。
	if hash, err := hashFileBounded(m.binaryPath, selfBinaryMaxBytes); err != nil {
		st.BinaryState = "unknown"
		st.Reason = appendSelfReason(st.Reason, "二进制哈希读取失败: "+shortErr(err))
	} else {
		st.BinarySHA256 = hash
		if m.persisted.BinaryBaselineSHA256 == "" {
			m.persisted.BinaryBaselineSHA256 = hash
			st.BinaryBaselineSHA256 = hash
			st.BinaryState = "first_seen"
		} else if hash == m.persisted.BinaryBaselineSHA256 {
			st.BinaryState = "unchanged"
		} else {
			st.BinaryState = "changed"
			pair := m.persisted.BinaryBaselineSHA256 + "|" + hash
			if m.persisted.LastAlertedBinary != pair {
				m.persisted.LastAlertedBinary = pair
				events = append(events, selfIntegrityEvent(m.agentID, "binary", m.binaryPath,
					m.persisted.BinaryBaselineSHA256, hash, now))
			}
		}
	}

	// 配置文件完整性（未配置或不存在时标记 none，不伪造校验结果）。
	if strings.TrimSpace(m.configPath) == "" {
		st.ConfigState = "none"
	} else if _, err := os.Stat(m.configPath); err != nil {
		if os.IsNotExist(err) {
			st.ConfigState = "none"
		} else {
			st.ConfigState = "unknown"
			st.Reason = appendSelfReason(st.Reason, "配置文件状态读取失败: "+shortErr(err))
		}
	} else if hash, err := hashFileBounded(m.configPath, selfConfigMaxBytes); err != nil {
		st.ConfigState = "unknown"
		st.Reason = appendSelfReason(st.Reason, "配置文件哈希读取失败: "+shortErr(err))
	} else {
		st.ConfigSHA256 = hash
		if m.persisted.ConfigBaselineSHA256 == "" {
			m.persisted.ConfigBaselineSHA256 = hash
			st.ConfigBaselineSHA256 = hash
			st.ConfigState = "first_seen"
		} else if hash == m.persisted.ConfigBaselineSHA256 {
			st.ConfigState = "unchanged"
		} else {
			st.ConfigState = "changed"
			pair := m.persisted.ConfigBaselineSHA256 + "|" + hash
			if m.persisted.LastAlertedConfig != pair {
				m.persisted.LastAlertedConfig = pair
				events = append(events, selfIntegrityEvent(m.agentID, "config", m.configPath,
					m.persisted.ConfigBaselineSHA256, hash, now))
			}
		}
	}

	// 状态目录类型与权限（只做有界探测，不在每轮反复写文件：仅首次或状态变化时探测）。
	st.StateDirState = m.checkStateDir()
	if st.StateDirState != "ok" && st.StateDirState != "unknown" && m.persisted.LastAlertedStateDir != st.StateDirState {
		m.persisted.LastAlertedStateDir = st.StateDirState
		events = append(events, selfStateDirEvent(m.agentID, m.stateDir, st.StateDirState, now))
		st.Reason = appendSelfReason(st.Reason, "状态目录异常: "+st.StateDirState)
	}

	// 上报阻断。
	st.UploadState = up.State
	st.ConsecutivePushFailures = up.Failures
	st.LastPushSuccessAt = up.LastSuccess
	st.LastPushError = up.LastError
	if up.State == "blocked" && up.Failures == selfUploadBlockedAfter {
		events = append(events, selfUploadBlockedEvent(m.agentID, up.Failures, up.LastError, now))
		st.Reason = appendSelfReason(st.Reason, fmt.Sprintf("主上报链路连续失败 %d 次", up.Failures))
	}

	// 综合状态与原因。
	switch {
	case st.BinaryState == "changed" || st.ConfigState == "changed":
		st.State = "integrity_changed"
		st.Reason = appendSelfReason(st.Reason, "二进制或配置文件与首次启动基线不一致（需人工核对是否为授权升级/配置变更）")
	case up.State == "blocked":
		st.State = "upload_blocked"
	case st.StateDirState == "world_writable" || st.StateDirState == "symlink" || st.StateDirState == "not_writable":
		st.State = "degraded"
	case len(degradedModules) > 0:
		st.State = "degraded"
		st.Reason = appendSelfReason(st.Reason, "关键采集模块降级: "+strings.Join(degradedModules, ","))
	default:
		st.State = "healthy"
	}
	if err := m.saveState(m.persisted); err != nil {
		st.Reason = appendSelfReason(st.Reason, "自身安全状态持久化失败: "+shortErr(err))
	}
	m.state = st
	return st, events
}

func (m *selfMonitor) checkStateDir() string {
	if strings.TrimSpace(m.stateDir) == "" {
		return "unknown"
	}
	info, err := os.Lstat(m.stateDir)
	if err != nil {
		if os.IsNotExist(err) {
			return "not_writable"
		}
		return "unknown"
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "symlink"
	}
	if !info.IsDir() {
		return "not_writable"
	}
	// Windows 的权限位不反映 ACL，world-writable 判断仅适用于 Unix 语义。
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o002 != 0 {
		return "world_writable"
	}
	f, err := os.CreateTemp(m.stateDir, ".selfcheck-*.tmp")
	if err != nil {
		return "not_writable"
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return "ok"
}

func selfIntegrityEvent(hostID, kind, path, baseline, current string, now time.Time) model.BehaviorEvent {
	seed := sha256.Sum256([]byte(hostID + "|" + kind + "|" + baseline + "|" + current))
	title := "Agent 二进制与首次启动基线不一致"
	if kind == "config" {
		title = "Agent 配置文件与首次启动基线不一致"
	}
	return model.BehaviorEvent{
		EventID:    "self-" + hex.EncodeToString(seed[:])[:16],
		Time:       now,
		Rule:       "BEH-035",
		Kind:       "health",
		Severity:   model.High,
		Score:      70,
		Title:      title,
		Target:     path,
		Detail:     fmt.Sprintf("%s 的 SHA-256 与首次启动基线不一致（基线 %s，当前 %s）；本地基线无法抵抗可同时修改二进制与状态文件的本机 root", path, shortDigest(baseline), shortDigest(current)),
		Advice:     "核对是否为授权升级或配置变更；非授权变更需隔离主机、核对二进制来源与登录记录，并重新建立可信基线",
		MITRE:      "T1562.001",
		Source:     "agent-selfcheck",
		TimeSource: "agent_wall",
		Evidence: []model.Evidence{
			{Kind: "self_integrity", Value: kind},
			{Kind: "path", Value: path},
			{Kind: "baseline_sha256", Value: baseline},
			{Kind: "actual_sha256", Value: current},
			{Kind: "boundary", Value: "local_baseline_not_root_proof"},
		},
	}
}

func selfStateDirEvent(hostID, stateDir, state string, now time.Time) model.BehaviorEvent {
	seed := sha256.Sum256([]byte(hostID + "|statedir|" + state + "|" + stateDir))
	return model.BehaviorEvent{
		EventID:    "self-" + hex.EncodeToString(seed[:])[:16],
		Time:       now,
		Rule:       "BEH-035",
		Kind:       "health",
		Severity:   model.High,
		Score:      65,
		Title:      "Agent 状态目录权限/类型异常",
		Target:     stateDir,
		Detail:     fmt.Sprintf("Agent 状态目录 %s 状态为 %s（可能被替换为符号链接、其他用户可写或不可写），WAL/Spool/基线可能被篡改或无法持久化", stateDir, state),
		Advice:     "立即核对状态目录所有者与权限（建议 0700/0750 且仅运行用户可写），确认是否被替换为符号链接；保留现场后恢复可信目录",
		MITRE:      "T1562.001",
		Source:     "agent-selfcheck",
		TimeSource: "agent_wall",
		Evidence: []model.Evidence{
			{Kind: "state_dir", Value: stateDir},
			{Kind: "state_dir_state", Value: state},
		},
	}
}

func selfUploadBlockedEvent(hostID string, failures int, lastErr string, now time.Time) model.BehaviorEvent {
	seed := sha256.Sum256([]byte(hostID + "|upload_blocked|" + now.Truncate(time.Minute).Format(time.RFC3339)))
	return model.BehaviorEvent{
		EventID:    "self-" + hex.EncodeToString(seed[:])[:16],
		Time:       now,
		Rule:       "BEH-035",
		Kind:       "health",
		Severity:   model.Medium,
		Score:      55,
		Title:      "Agent 主上报链路连续失败（上报可能被阻断）",
		Target:     "upload",
		Detail:     fmt.Sprintf("Agent 主上报链路连续失败 %d 次，最后一次错误：%s；独立健康通道仍尝试上报自身状态", failures, lastErr),
		Advice:     "检查网络、TLS 证书、Token/凭据与防火墙策略；确认是否为网络中断或被针对性阻断，核对服务端是否收到健康通道上报",
		MITRE:      "T1562.001",
		Source:     "agent-selfcheck",
		TimeSource: "agent_wall",
		Evidence: []model.Evidence{
			{Kind: "upload_state", Value: "blocked"},
			{Kind: "consecutive_failures", Value: strconv.Itoa(failures)},
		},
	}
}

// degradedModuleNames 汇总当前未生效/降级的关键采集模块（有界输出），用于自身健康状态。
func degradedModuleNames(cs model.CollectStatus) []string {
	var out []string
	for _, m := range cs.Coverage {
		if m.Configured && !m.Effective {
			out = append(out, m.Module+":"+m.Health)
		}
		if len(out) >= 8 {
			return out
		}
	}
	if cs.Audit != nil && cs.Audit.State != "healthy" && cs.Audit.State != "disabled" {
		out = append(out, "audit:"+cs.Audit.State)
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

func appendSelfReason(reason, add string) string {
	if reason == "" {
		return add
	}
	return reason + "；" + add
}

func hashFileBounded(path string, maxBytes int64) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("路径为空")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("目标是目录")
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return "", fmt.Errorf("文件大小 %d 超过上限 %d", info.Size(), maxBytes)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	if maxBytes > 0 && n > maxBytes {
		return "", fmt.Errorf("读取超过上限 %d", maxBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (m *selfMonitor) loadState() selfMonitorState {
	raw, err := os.ReadFile(filepath.Join(m.stateDir, selfStateFileName))
	if err != nil {
		return selfMonitorState{}
	}
	var st selfMonitorState
	if err := json.Unmarshal(raw, &st); err != nil {
		return selfMonitorState{}
	}
	return st
}

func (m *selfMonitor) saveState(st selfMonitorState) error {
	dir := m.stateDir
	if dir == "" {
		return fmt.Errorf("state-dir 为空")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	fh, err := os.CreateTemp(dir, ".agent-self-state-*.tmp")
	if err != nil {
		return err
	}
	tmp := fh.Name()
	if err := fh.Chmod(0o600); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := fh.Write(raw); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := fh.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, selfStateFileName)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDirFn(dir)
}
