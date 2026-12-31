package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/config"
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
	AgentInstanceID          string    `json:"agent_instance_id,omitempty"`
	BinaryBaselineSHA256     string    `json:"binary_baseline_sha256,omitempty"` // 可信基线（仅经签名/外部摘要/管理员审批后写入）
	BinaryObservedSHA256     string    `json:"binary_observed_sha256,omitempty"` // 未验证首次观察到的摘要（不视为可信）
	BinaryTrustVersion       string    `json:"binary_trust_version,omitempty"`
	BinaryTrustState         string    `json:"binary_trust_state,omitempty"` // trusted / unverified / invalid / upgraded
	BinarySignatureVerified  bool      `json:"binary_signature_verified,omitempty"`
	BinaryPublisher          string    `json:"binary_publisher,omitempty"`
	BinaryTrustSource        string    `json:"binary_trust_source,omitempty"`
	BinaryApprovalStatus     string    `json:"binary_approval_status,omitempty"`
	BinaryTrustInitializedAt time.Time `json:"binary_trust_initialized_at,omitempty"`
	ConfigBaselineSHA256     string    `json:"config_baseline_sha256,omitempty"`
	RestartCount             int       `json:"restart_count,omitempty"`
	LastRestartAt            time.Time `json:"last_restart_at,omitempty"`
	LastAlertedBinary        string    `json:"last_alerted_binary,omitempty"`
	LastAlertedConfig        string    `json:"last_alerted_config,omitempty"`
	LastAlertedStateDir      string    `json:"last_alerted_state_dir,omitempty"`
	LastAlertedUnverified    string    `json:"last_alerted_unverified,omitempty"`
	LastAlertedTrustInvalid  string    `json:"last_alerted_trust_invalid,omitempty"`
	LastObservedInstanceID   string    `json:"last_observed_instance_id,omitempty"`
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
	trustInited     bool
	trustInitErr    string
	trustState      string
	trustReason     string
}

// binaryTrustOptions 二进制首次信任/升级校验参数。
// 优先级：管理员显式审批摘要 > 发布签名公钥 > 安装阶段外部摘要 > 无外部信任（unverified）。
type binaryTrustOptions struct {
	Version       string
	PubKeyPath    string
	TrustedDigest string
	ApproveSHA256 string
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

// InitBinaryTrust 启动时建立/核对 Agent 二进制信任状态：
//   - 首次运行有发布签名/外部摘要/管理员审批 → 建立可信基线；
//   - 首次运行无外部信任 → first_seen_unverified（不自动信任当前二进制）；
//   - 后续与可信基线不一致：仅当发布签名或外部摘要授权且版本递增才允许升级；
//   - 降级版本、同版本摘要变化、损坏的状态文件 → 拒绝自动重建/拒绝启动。
func (m *selfMonitor) InitBinaryTrust(now time.Time, opts binaryTrustOptions) error {
	if m == nil {
		return errors.New("自身安全监控未初始化")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	prev, status := m.loadStateStatus()
	if status == "corrupt" {
		// 保留损坏文件作为证据，绝不自动重建可信基线；运行期上报 trust_state_invalid。
		m.persisted = selfMonitorState{}
		m.loaded = true
		m.trustInited = true
		m.trustState = "invalid"
		m.trustReason = "Agent 自身信任状态文件损坏，拒绝自动重建可信基线（保留原文件供人工核查）"
		return nil
	}
	m.persisted = prev
	m.loaded = true
	cur, err := hashFileBounded(m.binaryPath, selfBinaryMaxBytes)
	if err != nil {
		return fmt.Errorf("无法读取 Agent 二进制摘要: %w", err)
	}
	st := &m.persisted
	approve := strings.ToLower(strings.TrimSpace(opts.ApproveSHA256))
	digest := strings.ToLower(strings.TrimSpace(opts.TrustedDigest))
	pubKey := strings.TrimSpace(opts.PubKeyPath)
	version := strings.TrimSpace(opts.Version)

	// 1) 管理员显式审批：必须提供与当前二进制一致的摘要。
	if approve != "" {
		if approve != cur {
			return fmt.Errorf("审批摘要 %s 与当前二进制 %s 不一致，拒绝审批", shortDigest(approve), shortDigest(cur))
		}
		m.establishTrustLocked(st, cur, version, "admin_approval", false, "admin", now)
		st.LastAlertedBinary, st.LastAlertedUnverified, st.LastAlertedTrustInvalid = "", "", ""
		return m.saveTrustLocked(st, "trusted", "")
	}

	// 2) 已有可信基线：核对当前二进制与升级授权。
	if st.BinaryBaselineSHA256 != "" {
		if st.BinaryBaselineSHA256 == cur {
			m.trustInited = true
			m.trustState = "trusted"
			m.trustReason = ""
			return nil
		}
		authorized, newVersion, source, publisher, sigVerified, err := m.verifyBinaryUpgradeLocked(st, cur, version, pubKey, digest)
		if err != nil {
			return err
		}
		if authorized {
			oldVer := st.BinaryTrustVersion
			m.establishTrustLocked(st, cur, newVersion, source, sigVerified, publisher, now)
			st.LastAlertedBinary, st.LastAlertedUnverified, st.LastAlertedTrustInvalid = "", "", ""
			m.trustInited = true
			m.trustState = "upgraded"
			m.trustReason = fmt.Sprintf("Agent 二进制升级已授权（%s→%s，来源 %s）", oldVer, newVersion, source)
			if err := m.saveTrustLocked(st, "upgraded", m.trustReason); err != nil {
				return err
			}
			return nil
		}
		// 未授权变化：保留旧可信基线，运行期由 Observe 产生 BEH-035 并持续标记 changed。
		m.trustInited = true
		m.trustState = "trusted"
		m.trustReason = ""
		return nil
	}

	// 3) 无可信基线：仅外部信任来源可建立可信基线。
	if digest != "" {
		if digest != cur {
			return fmt.Errorf("安装阶段摘要与当前二进制不一致（期望 %s，实际 %s），拒绝启动", shortDigest(digest), shortDigest(cur))
		}
		m.establishTrustLocked(st, cur, version, "external_digest", false, "installer", now)
		st.LastAlertedUnverified, st.LastAlertedTrustInvalid = "", ""
		return m.saveTrustLocked(st, "trusted", "")
	}
	if pubKey != "" {
		publisher, verr := verifyBinarySignatureFile(m.binaryPath, pubKey)
		if verr != nil {
			return fmt.Errorf("首次运行二进制发布签名校验失败: %w", verr)
		}
		m.establishTrustLocked(st, cur, version, "release_signature", true, publisher, now)
		st.LastAlertedUnverified, st.LastAlertedTrustInvalid = "", ""
		return m.saveTrustLocked(st, "trusted", "")
	}

	// 4) 首次运行无外部信任：记录首次观察摘要但不视为可信，运行期上报 unverified。
	st.BinaryObservedSHA256 = cur
	st.BinaryTrustVersion = version
	st.BinaryTrustState = "unverified"
	st.BinaryTrustSource = "unverified"
	st.BinaryApprovalStatus = "unverified"
	st.BinarySignatureVerified = false
	st.BinaryPublisher = ""
	st.BinaryTrustInitializedAt = time.Time{}
	m.trustInited = true
	m.trustState = "unverified"
	m.trustReason = "首次运行未提供发布签名/安装摘要/管理员审批，当前二进制未建立可信基线"
	return m.saveTrustLocked(st, "unverified", m.trustReason)
}

// verifyBinaryUpgradeLocked 校验二进制升级是否获得授权（发布签名或外部摘要）且版本严格递增。
func (m *selfMonitor) verifyBinaryUpgradeLocked(st *selfMonitorState, cur, newVersion, pubKey, digest string) (authorized bool, version, source, publisher string, sigVerified bool, err error) {
	oldVersion := strings.TrimSpace(st.BinaryTrustVersion)
	cmp := compareAgentVersions(newVersion, oldVersion)
	if pubKey != "" {
		pubFingerprint, verr := verifyBinarySignatureFile(m.binaryPath, pubKey)
		if verr != nil {
			// 公钥已配置但签名无效：拒绝降级/未授权升级，不更新基线。
			return false, "", "", "", false, nil
		}
		if cmp < 0 {
			return false, "", "", "", false, fmt.Errorf("检测到 Agent 二进制降级运行：当前版本 %s 低于可信基线版本 %s，拒绝启动", newVersion, oldVersion)
		}
		if cmp == 0 {
			return false, "", "", "", false, fmt.Errorf("同版本 Agent 二进制摘要发生变化（版本 %s），拒绝启动；请递增版本并重新签名", newVersion)
		}
		return true, newVersion, "release_signature", pubFingerprint, true, nil
	}
	if digest != "" && digest == cur {
		if cmp < 0 {
			return false, "", "", "", false, fmt.Errorf("检测到 Agent 二进制降级运行：当前版本 %s 低于可信基线版本 %s，拒绝启动", newVersion, oldVersion)
		}
		if cmp == 0 {
			return false, "", "", "", false, fmt.Errorf("同版本 Agent 二进制摘要发生变化（版本 %s），拒绝启动", newVersion)
		}
		return true, newVersion, "external_digest", "installer", false, nil
	}
	return false, "", "", "", false, nil
}

func (m *selfMonitor) establishTrustLocked(st *selfMonitorState, sha, version, source string, sigVerified bool, publisher string, now time.Time) {
	st.BinaryBaselineSHA256 = sha
	st.BinaryObservedSHA256 = ""
	st.BinaryTrustVersion = version
	st.BinaryTrustState = "trusted"
	st.BinaryTrustSource = source
	st.BinaryApprovalStatus = "approved"
	st.BinarySignatureVerified = sigVerified
	st.BinaryPublisher = publisher
	st.BinaryTrustInitializedAt = now
}

func (m *selfMonitor) saveTrustLocked(st *selfMonitorState, trustState, reason string) error {
	m.trustInited = true
	m.trustState = trustState
	m.trustReason = reason
	if err := m.saveState(*st); err != nil {
		return fmt.Errorf("持久化 Agent 二进制信任状态失败: %w", err)
	}
	return nil
}

func verifyBinarySignatureFile(binaryPath, pubKeyPath string) (string, error) {
	info, err := os.Stat(binaryPath)
	if err != nil {
		return "", err
	}
	if info.Size() > selfBinaryMaxBytes {
		return "", fmt.Errorf("二进制大小 %d 超过签名校验读取上限 %d", info.Size(), selfBinaryMaxBytes)
	}
	data, err := os.ReadFile(binaryPath)
	if err != nil {
		return "", err
	}
	pub, err := config.VerifyDetachedSignature(data, binaryPath+".sig", pubKeyPath)
	if err != nil {
		return "", err
	}
	return config.PublicKeyFingerprint(pub), nil
}

// compareAgentVersions 比较点分数字版本（非数字后缀忽略）；无法解析时按字符串比较。
func compareAgentVersions(a, b string) int {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == b {
		return 0
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	numeric := true
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(pa) {
			var err error
			av, err = strconv.Atoi(strings.SplitN(pa[i], "-", 2)[0])
			if err != nil {
				numeric = false
			}
		}
		if i < len(pb) {
			var err error
			bv, err = strconv.Atoi(strings.SplitN(pb[i], "-", 2)[0])
			if err != nil {
				numeric = false
			}
		}
		if !numeric {
			break
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	if numeric {
		return 0
	}
	return strings.Compare(a, b)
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
		prev, status := m.loadStateStatus()
		if status == "corrupt" {
			m.persisted = selfMonitorState{}
			m.trustState = "invalid"
			m.trustReason = "Agent 自身信任状态文件损坏，拒绝自动重建可信基线（保留原文件供人工核查）"
		} else {
			m.persisted = prev
		}
		m.loaded = true
	}
	st := model.SelfHealth{
		AgentInstanceID:          instanceID,
		ProcessStartTime:         m.startTime,
		BinaryPath:               m.binaryPath,
		BinarySHA256:             m.persisted.BinaryBaselineSHA256,
		BinaryTrustVersion:       m.persisted.BinaryTrustVersion,
		BinaryTrustState:         m.persisted.BinaryTrustState,
		BinarySignatureVerified:  m.persisted.BinarySignatureVerified,
		BinaryPublisher:          m.persisted.BinaryPublisher,
		BinaryTrustSource:        m.persisted.BinaryTrustSource,
		BinaryApprovalStatus:     m.persisted.BinaryApprovalStatus,
		BinaryTrustInitializedAt: m.persisted.BinaryTrustInitializedAt,
		ConfigPath:               m.configPath,
		ConfigVersion:            m.configVersion,
		ConfigSignature:          m.configSignature,
		ConfigDigest:             m.configDigest,
		LastCheckAt:              now,
		DegradedModules:          append([]string(nil), degradedModules...),
		BinaryBaselineSHA256:     m.persisted.BinaryBaselineSHA256,
		ConfigBaselineSHA256:     m.persisted.ConfigBaselineSHA256,
		RestartCount:             m.persisted.RestartCount,
		LastRestartAt:            m.persisted.LastRestartAt,
	}
	if m.trustState == "invalid" {
		st.BinaryTrustState = "invalid"
	}
	if m.trustState == "upgraded" {
		st.BinaryTrustState = "upgraded"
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

	// 二进制信任与完整性：未建立可信基线时绝不自动信任当前二进制。
	if hash, err := hashFileBounded(m.binaryPath, selfBinaryMaxBytes); err != nil {
		st.BinaryState = "unknown"
		st.Reason = appendSelfReason(st.Reason, "二进制哈希读取失败: "+shortErr(err))
	} else {
		st.BinarySHA256 = hash
		switch {
		case m.trustState == "invalid" || m.persisted.BinaryTrustState == "invalid":
			st.BinaryState = "trust_state_invalid"
			st.BinaryTrustState = "invalid"
			st.Reason = appendSelfReason(st.Reason, m.trustReason)
			if m.persisted.LastAlertedTrustInvalid != "invalid" {
				m.persisted.LastAlertedTrustInvalid = "invalid"
				events = append(events, selfTrustInvalidEvent(m.agentID, m.stateDir, m.trustReason, now))
			}
		case m.persisted.BinaryBaselineSHA256 != "":
			if hash == m.persisted.BinaryBaselineSHA256 {
				st.BinaryState = "unchanged"
			} else {
				st.BinaryState = "changed"
				st.BinaryTrustState = "changed"
				pair := m.persisted.BinaryBaselineSHA256 + "|" + hash
				if m.persisted.LastAlertedBinary != pair {
					m.persisted.LastAlertedBinary = pair
					events = append(events, selfIntegrityEvent(m.agentID, "binary", m.binaryPath,
						m.persisted.BinaryBaselineSHA256, hash, now))
				}
			}
		default:
			// 未建立可信基线：仅记录观察摘要并明确标记 unverified，不写入可信基线。
			st.BinaryTrustState = "unverified"
			if m.persisted.BinaryObservedSHA256 == "" {
				m.persisted.BinaryObservedSHA256 = hash
				st.BinaryState = "first_seen_unverified"
			} else if hash == m.persisted.BinaryObservedSHA256 {
				st.BinaryState = "first_seen_unverified"
			} else {
				st.BinaryState = "changed_unverified"
				st.BinaryTrustState = "unverified_changed"
				pair := "unverified|" + m.persisted.BinaryObservedSHA256 + "|" + hash
				if m.persisted.LastAlertedUnverified != pair {
					m.persisted.LastAlertedUnverified = pair
					events = append(events, selfUnverifiedChangedEvent(m.agentID, m.binaryPath, m.persisted.BinaryObservedSHA256, hash, now))
				}
			}
			if m.persisted.LastAlertedUnverified == "" || m.persisted.LastAlertedUnverified == "first_seen" {
				if m.persisted.LastAlertedUnverified == "" {
					m.persisted.LastAlertedUnverified = "first_seen"
					events = append(events, selfBinaryUnverifiedEvent(m.agentID, m.binaryPath, hash, m.trustReason, now))
				}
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
	case m.trustState == "invalid" || m.persisted.BinaryTrustState == "invalid":
		st.State = "integrity_changed"
		st.Reason = appendSelfReason(st.Reason, "Agent 自身信任状态损坏，未建立可信二进制基线（拒绝自动重建）")
	case st.BinaryState == "changed" || st.BinaryState == "changed_unverified" || st.ConfigState == "changed":
		st.State = "integrity_changed"
		st.Reason = appendSelfReason(st.Reason, "二进制或配置文件与可信基线不一致（需人工核对是否为授权升级/配置变更）")
	case st.BinaryState == "first_seen_unverified":
		st.State = "unverified"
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
	if m.trustState != "invalid" {
		if err := m.saveState(m.persisted); err != nil {
			st.Reason = appendSelfReason(st.Reason, "自身安全状态持久化失败: "+shortErr(err))
		}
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

func selfBinaryUnverifiedEvent(hostID, path, sha, reason string, now time.Time) model.BehaviorEvent {
	seed := sha256.Sum256([]byte(hostID + "|binary_unverified|" + sha))
	return model.BehaviorEvent{
		EventID:    "self-" + hex.EncodeToString(seed[:])[:16],
		Time:       now,
		Rule:       "BEH-035",
		Kind:       "health",
		Severity:   model.Medium,
		Score:      50,
		Title:      "Agent 二进制首次运行未建立可信基线",
		Target:     path,
		Detail:     fmt.Sprintf("Agent 二进制 %s（SHA-256 %s）首次运行未提供发布签名、安装摘要或管理员审批，已标记 first_seen_unverified，未自动视为可信；%s", path, shortDigest(sha), reason),
		Advice:     "使用 --binary-pubkey 校验发布签名、--binary-trust-digest 提供安装摘要，或核对后执行 --approve-binary-sha256 显式审批",
		MITRE:      "T1562.001",
		Source:     "agent-selfcheck",
		TimeSource: "agent_wall",
		Evidence: []model.Evidence{
			{Kind: "binary_sha256", Value: sha},
			{Kind: "binary_trust_state", Value: "unverified"},
		},
	}
}

func selfUnverifiedChangedEvent(hostID, path, first, current string, now time.Time) model.BehaviorEvent {
	seed := sha256.Sum256([]byte(hostID + "|binary_unverified_changed|" + first + "|" + current))
	return model.BehaviorEvent{
		EventID:    "self-" + hex.EncodeToString(seed[:])[:16],
		Time:       now,
		Rule:       "BEH-035",
		Kind:       "health",
		Severity:   model.High,
		Score:      65,
		Title:      "Agent 二进制与首次观察摘要不一致（未建立可信基线）",
		Target:     path,
		Detail:     fmt.Sprintf("Agent 二进制 %s 与首次观察摘要不一致（首次 %s，当前 %s）；当前仍为未验证状态，不得视为可信", path, shortDigest(first), shortDigest(current)),
		Advice:     "立即核对二进制来源与发布签名；确认无误后重新安装并显式审批可信基线",
		MITRE:      "T1562.001",
		Source:     "agent-selfcheck",
		TimeSource: "agent_wall",
		Evidence: []model.Evidence{
			{Kind: "binary_first_seen_sha256", Value: first},
			{Kind: "binary_actual_sha256", Value: current},
			{Kind: "binary_trust_state", Value: "unverified_changed"},
		},
	}
}

func selfTrustInvalidEvent(hostID, stateDir, reason string, now time.Time) model.BehaviorEvent {
	seed := sha256.Sum256([]byte(hostID + "|trust_invalid|" + stateDir))
	return model.BehaviorEvent{
		EventID:    "self-" + hex.EncodeToString(seed[:])[:16],
		Time:       now,
		Rule:       "BEH-035",
		Kind:       "health",
		Severity:   model.High,
		Score:      75,
		Title:      "Agent 自身信任状态损坏（拒绝自动重建可信基线）",
		Target:     stateDir,
		Detail:     fmt.Sprintf("Agent 自身信任状态文件损坏或被篡改，已保留原文件且拒绝自动重建可信二进制基线：%s", reason),
		Advice:     "人工核对二进制与状态文件来源，确认无误后移除损坏状态文件并使用显式审批/签名重新建立信任",
		MITRE:      "T1562.001",
		Source:     "agent-selfcheck",
		TimeSource: "agent_wall",
		Evidence: []model.Evidence{
			{Kind: "trust_state", Value: "invalid"},
			{Kind: "state_dir", Value: stateDir},
		},
	}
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

// loadStateStatus 返回状态文件内容与状态（ok / missing / corrupt）。
// 损坏状态不得当作"首次运行"静默重建可信基线。
func (m *selfMonitor) loadStateStatus() (selfMonitorState, string) {
	raw, err := os.ReadFile(filepath.Join(m.stateDir, selfStateFileName))
	if err != nil {
		if os.IsNotExist(err) {
			return selfMonitorState{}, "missing"
		}
		return selfMonitorState{}, "corrupt"
	}
	var st selfMonitorState
	if err := json.Unmarshal(raw, &st); err != nil {
		return selfMonitorState{}, "corrupt"
	}
	return st, "ok"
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
