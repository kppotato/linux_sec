package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 敏感文件完整性基线：显式审批初始化 + 有界 SHA-256 核验。
// 重要边界：本地基线与哈希无法抵抗可同时修改文件与基线文件的本机 root；
// 因此强制记录审批人与 trust_anchor=local_approval，并在状态中显式声明该边界，
// 不把"基线无差异"表述为"抗 root 篡改"或"一定安全"。

const (
	sensitiveBaselineFileName      = "sensitive-baseline.json"
	sensitiveBaselineVersion       = 1
	sensitiveBaselineTrustAnchor   = "local_approval"
	sensitiveBaselineWarning       = "本地基线与哈希可由本机 root 同时篡改；需配合远端可信锚或只读存储"
	sensitiveBaselineDefaultSec    = 60
	sensitiveBaselineMaxFileBytes  = 1 << 20 // 单文件最大哈希读取 1MB
	sensitiveBaselineMaxTotalBytes = 4 << 20 // 单轮最大哈希读取 4MB
	sensitiveBaselineMaxFiles      = 32      // 单轮最多核验文件数
	sensitiveBaselineMaxReasons    = 10      // 状态中最多保留的异常原因数
)

// defaultSensitiveBaselineFiles 默认敏感文件清单（均为小体积、高价值文件，避免影响业务 I/O）。
var defaultSensitiveBaselineFiles = []string{
	"/etc/passwd",
	"/etc/shadow",
	"/etc/group",
	"/etc/gshadow",
	"/etc/sudoers",
	"/etc/ssh/sshd_config",
	"/etc/crontab",
	"/etc/ld.so.preload",
}

type sensitiveFileDigest struct {
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Mode      uint32 `json:"mode,omitempty"`
	UID       int    `json:"uid,omitempty"`
	GID       int    `json:"gid,omitempty"`
	MTimeUnix int64  `json:"mtime_unix,omitempty"`
}

type sensitiveBaselineData struct {
	Version     int                            `json:"version"`
	HostID      string                         `json:"host_id"`
	ApprovedBy  string                         `json:"approved_by"`
	ApprovedAt  time.Time                      `json:"approved_at"`
	TrustAnchor string                         `json:"trust_anchor"`
	Warning     string                         `json:"warning,omitempty"`
	Files       map[string]sensitiveFileDigest `json:"files"`
}

type sensitiveBaselineBudget struct {
	MaxFiles      int
	MaxFileBytes  int64
	MaxTotalBytes int64
}

func defaultSensitiveBaselineBudget() sensitiveBaselineBudget {
	return sensitiveBaselineBudget{
		MaxFiles:      sensitiveBaselineMaxFiles,
		MaxFileBytes:  sensitiveBaselineMaxFileBytes,
		MaxTotalBytes: sensitiveBaselineMaxTotalBytes,
	}
}

type sensitiveBaselineMonitor struct {
	root     *fsutil.Root
	path     string
	hostID   string
	files    []string
	interval time.Duration
	budget   sensitiveBaselineBudget

	mu          sync.Mutex
	lastCheck   time.Time
	status      model.SensitiveBaselineStatus
	lastAlerted map[string]string // path -> 最近已告警的 sha256，避免同一篡改每轮刷屏
}

func newSensitiveBaselineMonitor(root *fsutil.Root, stateDir, hostID string, files []string, interval time.Duration, enabled bool) *sensitiveBaselineMonitor {
	if len(files) == 0 {
		files = append([]string(nil), defaultSensitiveBaselineFiles...)
	}
	sort.Strings(files)
	if interval <= 0 {
		interval = sensitiveBaselineDefaultSec * time.Second
	}
	m := &sensitiveBaselineMonitor{
		root:        root,
		path:        filepath.Join(stateDir, sensitiveBaselineFileName),
		hostID:      hostID,
		files:       files,
		interval:    interval,
		budget:      defaultSensitiveBaselineBudget(),
		lastAlerted: map[string]string{},
	}
	if !enabled {
		m.status.State = "disabled"
	} else {
		m.status.State = "uninitialized"
	}
	return m
}

func (m *sensitiveBaselineMonitor) fileList() []string {
	if m == nil {
		return nil
	}
	return append([]string(nil), m.files...)
}

func (m *sensitiveBaselineMonitor) Status() model.SensitiveBaselineStatus {
	if m == nil {
		return model.SensitiveBaselineStatus{State: "disabled"}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneSensitiveStatus(m.status)
}

func cloneSensitiveStatus(s model.SensitiveBaselineStatus) model.SensitiveBaselineStatus {
	s.Mismatches = append([]string(nil), s.Mismatches...)
	s.Errors = append([]string(nil), s.Errors...)
	return s
}

// hashFile 以有界读取计算文件 SHA-256 与元信息；超限返回错误，绝不把部分内容当作完整哈希。
func hashFile(root *fsutil.Root, p string, maxBytes int64) (sensitiveFileDigest, error) {
	data, truncated, err := root.ReadBytesLimit(p, maxBytes)
	if err != nil {
		return sensitiveFileDigest{}, err
	}
	if truncated {
		return sensitiveFileDigest{}, fmt.Errorf("文件超过哈希预算 %d 字节", maxBytes)
	}
	sum := sha256.Sum256(data)
	info, err := root.Stat(p)
	if err != nil {
		return sensitiveFileDigest{}, err
	}
	if info.IsDir() {
		return sensitiveFileDigest{}, fmt.Errorf("目标是目录而非文件")
	}
	d := sensitiveFileDigest{
		SHA256:    hex.EncodeToString(sum[:]),
		Size:      int64(len(data)),
		MTimeUnix: info.ModTime().Unix(),
	}
	if mode, uid, gid, ok := fileStatExtra(info); ok {
		d.Mode, d.UID, d.GID = mode, uid, gid
	}
	return d, nil
}

// Init 要求显式审批人，按当前主机状态生成基线并原子落盘。
// 审批初始化只能在确认主机干净时执行；已存在基线时拒绝覆盖，防止抹掉偏离证据。
func (m *sensitiveBaselineMonitor) Init(approver string, now time.Time) error {
	if m == nil {
		return errors.New("敏感基线监控未初始化")
	}
	approver = strings.TrimSpace(approver)
	if len(approver) < 2 {
		return errors.New("必须提供显式审批人（--baseline-approver），禁止自动信任当前主机状态")
	}
	if now.IsZero() {
		now = time.Now()
	}
	files := map[string]sensitiveFileDigest{}
	for _, p := range m.files {
		d, err := hashFile(m.root, p, m.budget.MaxFileBytes)
		if err != nil {
			return fmt.Errorf("基线初始化读取 %s 失败: %w", p, err)
		}
		files[p] = d
	}
	data := sensitiveBaselineData{
		Version:     sensitiveBaselineVersion,
		HostID:      m.hostID,
		ApprovedBy:  approver,
		ApprovedAt:  now,
		TrustAnchor: sensitiveBaselineTrustAnchor,
		Warning:     sensitiveBaselineWarning,
		Files:       files,
	}
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if _, err := os.Lstat(m.path); err == nil {
		return fmt.Errorf("基线 %s 已存在，拒绝覆盖以保留审批与偏离证据；如需重新审批请先人工保留旧基线", m.path)
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp := m.path + ".tmp"
	fh, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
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
	// 原子 no-replace 落盘：避免并发初始化或竞态覆盖既有基线。
	if err := renameNoReplaceFallback(tmp, m.path); err != nil {
		_ = os.Remove(tmp)
		if os.IsExist(err) {
			return fmt.Errorf("基线 %s 已存在，拒绝覆盖以保留审批与偏离证据", m.path)
		}
		return err
	}
	_ = syncDir(dir)
	return nil
}

func (m *sensitiveBaselineMonitor) loadBaseline() (sensitiveBaselineData, error) {
	raw, err := os.ReadFile(m.path)
	if err != nil {
		return sensitiveBaselineData{}, err
	}
	var b sensitiveBaselineData
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, fmt.Errorf("基线文件损坏: %w", err)
	}
	if b.Version != sensitiveBaselineVersion || len(b.Files) == 0 || strings.TrimSpace(b.ApprovedBy) == "" {
		return b, errors.New("基线缺少版本号、审批人或文件清单")
	}
	if m.hostID != "" && b.HostID != "" && b.HostID != m.hostID {
		return b, fmt.Errorf("基线主机身份不匹配: %s != %s", b.HostID, m.hostID)
	}
	return b, nil
}

// Observe 按周期核验敏感文件完整性，返回新发现的偏离事件与当前状态。
// 基线缺失/损坏/主机不匹配时不产生告警，而是显式报告 uninitialized/invalid，
// 避免把"没有基线"误判为"文件未篡改"。
func (m *sensitiveBaselineMonitor) Observe(now time.Time) ([]model.BehaviorEvent, model.SensitiveBaselineStatus) {
	if m == nil {
		return nil, model.SensitiveBaselineStatus{State: "disabled"}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	if m.status.State == "disabled" {
		return nil, cloneSensitiveStatus(m.status)
	}
	if !m.lastCheck.IsZero() && now.Sub(m.lastCheck) < m.interval {
		return nil, cloneSensitiveStatus(m.status)
	}
	m.lastCheck = now
	state := m.status

	b, err := m.loadBaseline()
	if err != nil {
		if os.IsNotExist(err) {
			state = model.SensitiveBaselineStatus{State: "uninitialized", Reason: "尚未通过 --init-sensitive-baseline 显式审批初始化", LastCheckAt: now}
		} else {
			state = model.SensitiveBaselineStatus{State: "invalid", Reason: err.Error(), LastCheckAt: now}
		}
		m.status = state
		return nil, cloneSensitiveStatus(state)
	}
	state = model.SensitiveBaselineStatus{
		State:       "healthy",
		ApprovedBy:  b.ApprovedBy,
		ApprovedAt:  b.ApprovedAt,
		TrustAnchor: b.TrustAnchor,
		LastCheckAt: now,
		Files:       len(b.Files),
	}
	var events []model.BehaviorEvent
	readErrs := 0
	totalBytes := int64(0)
	checked := 0
	for _, p := range m.files {
		if checked >= m.budget.MaxFiles || totalBytes >= m.budget.MaxTotalBytes {
			state.Reason = appendSensitiveReason(state.Reason, "本轮哈希预算耗尽，存在未核验文件")
			if state.State == "healthy" {
				state.State = "partial"
			}
			break
		}
		want, ok := b.Files[p]
		if !ok {
			// 基线中未包含的新增关注文件：不伪造基线，显式提示需重新审批。
			if len(state.Errors) < sensitiveBaselineMaxReasons {
				state.Errors = append(state.Errors, "基线缺少文件 "+p)
			}
			if state.State == "healthy" {
				state.State = "partial"
			}
			continue
		}
		got, err := hashFile(m.root, p, m.budget.MaxFileBytes)
		if err != nil {
			readErrs++
			if len(state.Errors) < sensitiveBaselineMaxReasons {
				state.Errors = append(state.Errors, p+": "+err.Error())
			}
			continue
		}
		checked++
		totalBytes += got.Size
		if got.SHA256 == want.SHA256 {
			delete(m.lastAlerted, p)
			continue
		}
		state.State = "mismatch"
		state.Mismatches = append(state.Mismatches, p)
		if m.lastAlerted[p] == got.SHA256 {
			continue
		}
		m.lastAlerted[p] = got.SHA256
		events = append(events, sensitiveMismatchEvent(m.hostID, p, want, got, now))
	}
	state.Checked = checked
	if readErrs > 0 {
		if state.State == "healthy" {
			state.State = "partial"
		}
		state.Reason = appendSensitiveReason(state.Reason, fmt.Sprintf("%d 个文件哈希读取失败，不得解释为未篡改", readErrs))
	}
	if readErrs == 0 {
		state.LastSuccessAt = now
	}
	m.status = state
	return events, cloneSensitiveStatus(state)
}

func appendSensitiveReason(reason, add string) string {
	if reason == "" {
		return add
	}
	return reason + "；" + add
}

func sensitiveMismatchEvent(hostID, p string, want, got sensitiveFileDigest, now time.Time) model.BehaviorEvent {
	short := func(s string) string {
		if len(s) > 16 {
			return s[:16]
		}
		return s
	}
	return model.BehaviorEvent{
		EventID:  "sb-" + fmt.Sprintf("%x", sha256.Sum256([]byte(hostID+"|"+p+"|"+got.SHA256)))[:16],
		Time:     now,
		Rule:     "BEH-032",
		Kind:     "file",
		Severity: model.Critical,
		Score:    90,
		Title:    "敏感文件完整性基线偏离",
		Target:   p,
		Detail: fmt.Sprintf("文件 %s 的 SHA-256 与审批基线不一致（期望 %s，实际 %s，大小 %d→%d）；%s",
			p, short(want.SHA256), short(got.SHA256), want.Size, got.Size, sensitiveBaselineWarning),
		Advice: "立即保留当前文件副本与审计日志，确认是否为授权变更；非授权变更需隔离主机并排查账户/登录链路",
		MITRE:  "T1565.001",
		Source: "sensitive-baseline",
		Evidence: []model.Evidence{
			{Kind: "file", Value: p},
			{Kind: "baseline_sha256", Value: want.SHA256},
			{Kind: "actual_sha256", Value: got.SHA256},
			{Kind: "approval", Value: "local_approval（本地基线，不等同于抗本机 root 篡改）"},
		},
	}
}
