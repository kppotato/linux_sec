package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

const (
	defaultAuditHealthInterval = 15 * time.Second
	defaultAuditProbeInterval  = 5 * time.Minute
	auditProbeMaxReadBytes     = 1 << 20
	auditProbeWait             = 700 * time.Millisecond
)

// auditHealthMonitor 对 Audit 的实际内核/规则/日志/读取链路做有界核验。
// 默认仅核验状态；端到端受控采集验证需显式启用（--audit-probe）。
type auditHealthMonitor struct {
	root          *fsutil.Root
	rulesFile     string
	interval      time.Duration
	probeEnabled  bool
	probeInterval time.Duration
	command       func(context.Context, string, ...string) ([]byte, error)
	probeExec     func(context.Context, string, ...string) error
	now           func() time.Time
	live          *bool // 仅测试注入：离线根目录也可模拟 live Audit 状态

	mu                sync.Mutex
	lastCheck         time.Time
	cached            model.AuditHealth
	hasCache          bool
	hasLost           bool
	lastLost          int64
	lastProbe         time.Time
	lastCursor        int64
	lastCursorAdvance time.Time
	lastRuleDigest    string
	lastRuleMatched   int
	lastRuleExpected  int
	lastRuleCheckOK   bool
}

func newAuditHealthMonitor(root *fsutil.Root, rulesFile string, interval, probeInterval time.Duration, probeEnabled bool) *auditHealthMonitor {
	if interval <= 0 {
		interval = defaultAuditHealthInterval
	}
	if probeInterval <= 0 {
		probeInterval = defaultAuditProbeInterval
	}
	return &auditHealthMonitor{
		root:          root,
		rulesFile:     rulesFile,
		interval:      interval,
		probeEnabled:  probeEnabled,
		probeInterval: probeInterval,
		command:       runAuditCommand,
		probeExec:     runAuditProbeCommand,
		now:           time.Now,
	}
}

func runAuditCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func runAuditProbeCommand(ctx context.Context, name string, args ...string) error {
	return exec.CommandContext(ctx, name, args...).Run()
}

// Observe 返回当前 Audit 健康快照；昂贵的外部命令按 interval 限频，并复用缓存。
func (m *auditHealthMonitor) Observe(now time.Time, tailer *behavior.AuditTailer, pump *auditPump, logGapBytes int64) model.AuditHealth {
	if m == nil {
		return model.AuditHealth{State: "unknown", Reason: "Audit 健康监测未初始化"}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = m.now()
	}
	ah := model.AuditHealth{
		State:        "unknown",
		Architecture: runtime.GOARCH,
		LastCheckAt:  m.lastCheck,
		LogGapBytes:  logGapBytes,
	}
	if tailer != nil {
		ah.CursorOffset = tailer.CommittedOffset()
		if ah.CursorOffset > m.lastCursor {
			m.lastCursor = ah.CursorOffset
			m.lastCursorAdvance = now
		}
		ah.LastCursorAdvanceAt = m.lastCursorAdvance
	}
	if pump != nil {
		ah.LastReadAt = pump.LastReadAt()
		ah.LastEventAt = pump.LastEventAt()
	}
	if m.root == nil || !m.isLive() {
		ah.State = "disabled"
		ah.Reason = "离线根目录模式或不支持 Audit 状态核验"
		return ah
	}
	if tailer == nil || !tailer.Available() {
		ah.State = "unavailable"
		ah.Reason = "audit.log 不存在或不可读"
		return ah
	}
	if !m.hasCache || m.lastCheck.IsZero() || now.Sub(m.lastCheck) >= m.interval {
		m.refreshLocked(now, tailer, &ah)
		m.cached = ah
		m.lastCheck = now
		m.hasCache = true
	} else {
		ah = m.cached
		ah.LastCheckAt = m.lastCheck
		ah.LogGapBytes = logGapBytes
		ah.CursorOffset = 0
		ah.LastCursorAdvanceAt = time.Time{}
		if tailer != nil {
			ah.CursorOffset = tailer.CommittedOffset()
			ah.LastCursorAdvanceAt = m.lastCursorAdvance
		}
		if pump != nil {
			ah.LastReadAt = pump.LastReadAt()
			ah.LastEventAt = pump.LastEventAt()
		}
	}
	// 即使规则核验命中缓存，也按缓存周期重新评估丢失增量带来的过载状态。
	if ah.LostDelta > 0 && ah.State == "healthy" {
		ah.State = "overloaded"
		appendAuditReason(&ah.Reason, "内核 audit_lost 增长")
	}
	return ah
}

func (m *auditHealthMonitor) isLive() bool {
	if m.live != nil {
		return *m.live
	}
	return m.root != nil && m.root.IsLive()
}

func (m *auditHealthMonitor) refreshLocked(now time.Time, tailer *behavior.AuditTailer, ah *model.AuditHealth) {
	ah.AuditdRunning = auditdRunning(m.root)
	ah.RuleFileDigest = auditRulesVersion(m.root, m.rulesFile)
	ah.RuleSetVersion = ah.RuleFileDigest

	// 1) 内核状态：每个字段独立解析与标记有效性，缺失/读取失败不得用 0 代表正常。
	ah.StatusReadAt = now
	statusCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	statusOut, statusErr := m.command(statusCtx, "auditctl", "-s")
	cancel()
	st := parseAuditctlStatusFields(statusOut)
	if statusErr != nil {
		ah.StatusError = shortErr(statusErr)
		// 无 auditctl 时仅对缺失字段退回 /proc 内核计数；enabled 无法确认，不能判 healthy。
		pBacklog, pLimit, pLost, bOK, lOK, lostOK := readAuditKernelStatsValidFn(m.root)
		if !st.BacklogValid && bOK {
			st.Backlog, st.BacklogValid = pBacklog, true
		}
		if !st.BacklogLimitValid && lOK {
			st.BacklogLimit, st.BacklogLimitValid = pLimit, true
		}
		if !st.LostValid && lostOK {
			st.Lost, st.LostValid = pLost, true
		}
		appendAuditReason(&ah.Reason, "auditctl -s 不可用: "+shortErr(statusErr))
	} else if len(st.ParseErrors) > 0 {
		ah.StatusError = strings.Join(st.ParseErrors, "; ")
		appendAuditReason(&ah.Reason, "auditctl -s 输出字段异常: "+ah.StatusError)
	}
	ah.EnabledValid = st.EnabledValid
	ah.KernelEnabled = st.EnabledValid && st.Enabled > 0
	ah.Backlog, ah.BacklogValid = st.Backlog, st.BacklogValid
	ah.BacklogLimit, ah.BacklogLimitValid = st.BacklogLimit, st.BacklogLimitValid
	ah.LostTotal, ah.LostValid = st.Lost, st.LostValid
	if ah.LostValid {
		if m.hasLost && ah.LostTotal >= m.lastLost {
			ah.LostDelta = ah.LostTotal - m.lastLost
		}
		m.hasLost = true
		m.lastLost = ah.LostTotal
	}

	// 2) 有效规则集：读取是否成功 → 能否解析 → 与受控清单比较，三步分离。
	ah.RuleCheckTime = now
	expected := expectedAuditRules(ah.Architecture)
	ah.ExpectedRules = len(expected)
	rulesCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	rulesOut, rulesErr := m.command(rulesCtx, "auditctl", "-l")
	cancel()
	if rulesErr != nil {
		// 命令不存在/执行失败/权限不足：无法确认规则状态，必须是 unknown，不能推定被篡改或正常。
		ah.RulesValid = false
		ah.RuleCheckStatus = "unknown"
		ah.RuleReadError = shortErr(rulesErr)
		appendAuditReason(&ah.Reason, "无法读取有效规则集（auditctl -l）: "+ah.RuleReadError)
	} else {
		rules, parseErrs := parseAuditctlRulesStrict(rulesOut)
		if len(parseErrs) > 0 {
			ah.RulesValid = false
			ah.RuleCheckStatus = "unknown"
			ah.RuleReadError = "有效规则输出无法解析: " + parseErrs[0]
			appendAuditReason(&ah.Reason, ah.RuleReadError)
		} else {
			ah.RulesValid = true
			ah.EffectiveRuleSetDigest = effectiveRuleDigest(rules)
			matched, missing, conflicts, never := evaluateAuditRules(expected, rules)
			ah.MatchedRules = matched
			ah.MissingRules = missing
			ah.ConflictingRules = conflicts
			ah.NeverRules = never
			switch {
			case len(conflicts) > 0:
				ah.RuleCheckStatus = "tampered"
			case m.lastRuleCheckOK && m.lastRuleMatched > matched && len(missing) > 0:
				// 上次核验全部/更多规则存在，本次有效规则减少：可证明有效规则集发生变化。
				ah.RuleCheckStatus = "tampered"
			case len(missing) > 0 || len(never) > 0:
				ah.RuleCheckStatus = "partial"
			default:
				ah.RuleCheckStatus = "ok"
			}
			m.lastRuleDigest = ah.EffectiveRuleSetDigest
			m.lastRuleMatched = matched
			m.lastRuleExpected = len(expected)
			m.lastRuleCheckOK = true
		}
	}

	switch {
	case !ah.EnabledValid:
		ah.State = "unknown"
		appendAuditReason(&ah.Reason, "无法确认内核 Audit enabled 状态（字段缺失或读取失败）")
	case !ah.KernelEnabled:
		ah.State = "unavailable"
		appendAuditReason(&ah.Reason, "内核 Audit 未启用")
	case !ah.AuditdRunning:
		ah.State = "unavailable"
		appendAuditReason(&ah.Reason, "未检测到 auditd 进程")
	case !ah.RulesValid:
		ah.State = "unknown"
		appendAuditReason(&ah.Reason, "无法确认有效规则集（读取/解析失败，状态未知）")
	case ah.RuleCheckStatus == "tampered":
		ah.State = "tampered"
		if len(ah.ConflictingRules) > 0 {
			appendAuditReason(&ah.Reason, fmt.Sprintf("有效规则存在 %d 条过滤冲突项（如 %s）", len(ah.ConflictingRules), ah.ConflictingRules[0]))
		}
		if len(ah.MissingRules) > 0 {
			appendAuditReason(&ah.Reason, fmt.Sprintf("有效规则较上次核验减少/缺少 %d 条必需项（如 %s）", len(ah.MissingRules), ah.MissingRules[0]))
		}
		if len(ah.NeverRules) > 0 {
			appendAuditReason(&ah.Reason, fmt.Sprintf("同时存在 %d 条 never 规则", len(ah.NeverRules)))
		}
	case ah.RuleCheckStatus == "partial":
		ah.State = "partial"
		if len(ah.MissingRules) > 0 {
			appendAuditReason(&ah.Reason, fmt.Sprintf("有效规则缺少 %d 条必需项（如 %s）", len(ah.MissingRules), ah.MissingRules[0]))
		}
		if len(ah.NeverRules) > 0 {
			// never 规则可能是系统合法配置，也可能过滤关键事件；无法证明时标记 partial 而非断言被篡改。
			appendAuditReason(&ah.Reason, fmt.Sprintf("存在 %d 条 never 规则，可能过滤关键事件（需人工确认）", len(ah.NeverRules)))
		}
	case ah.RuleCheckStatus == "unknown":
		ah.State = "unknown"
	case !ah.BacklogValid || !ah.BacklogLimitValid || !ah.LostValid:
		ah.State = "partial"
		invalid := auditInvalidFields(ah)
		appendAuditReason(&ah.Reason, "部分内核 Audit 状态字段不可读（不得用 0 代表正常）: "+strings.Join(invalid, ","))
	case ah.LostDelta > 0:
		ah.State = "overloaded"
		appendAuditReason(&ah.Reason, "内核 audit_lost 增长")
	case ah.BacklogLimit > 0 && ah.Backlog >= ah.BacklogLimit*8/10:
		ah.State = "overloaded"
		appendAuditReason(&ah.Reason, "Audit backlog 达到上限 80%")
	default:
		ah.State = "healthy"
	}

	if m.probeEnabled && (ah.State == "healthy" || ah.State == "partial") {
		if m.lastProbe.IsZero() || now.Sub(m.lastProbe) >= m.probeInterval {
			probeState, probeReason := m.runProbeLocked(now, tailer)
			ah.ProbeState = probeState
			ah.ProbeReason = probeReason
			ah.LastProbeAt = now
			m.lastProbe = now
			if probeState != "passed" {
				ah.State = "partial"
				appendAuditReason(&ah.Reason, "端到端采集验证未通过: "+probeReason)
			}
		} else {
			ah.ProbeState = "not_due"
		}
	} else {
		ah.ProbeState = "disabled"
	}
}

// runProbeLocked 执行受控正向验证：触发一次无害 execve，检查唯一 token 是否进入
// 目标 audit.log 且能被 Agent 现有解析器还原为 ExecEvent。不推进 Agent 游标。
func (m *auditHealthMonitor) runProbeLocked(now time.Time, tailer *behavior.AuditTailer) (string, string) {
	if tailer == nil || tailer.Path == "" {
		return "disabled", "未配置 audit.log 路径"
	}
	before, err := os.Stat(tailer.Path)
	if err != nil {
		return "unknown", "读取 audit.log 状态失败: " + shortErr(err)
	}
	token := auditProbeToken(now)
	probeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := m.probeExec(probeCtx, "/bin/true", token); err != nil {
		return "failed", "执行受控测试命令失败: " + shortErr(err)
	}
	deadline := time.Now().Add(auditProbeWait)
	for {
		after, err := os.Stat(tailer.Path)
		if err != nil {
			return "unknown", "读取 audit.log 状态失败: " + shortErr(err)
		}
		if !os.SameFile(before, after) {
			return "unknown", "受控验证期间 audit.log 发生轮转，无法判定"
		}
		delta := after.Size() - before.Size()
		if delta > auditProbeMaxReadBytes {
			return "unknown", "受控验证期间新增日志超过读取上限"
		}
		if delta > 0 {
			f, err := os.Open(tailer.Path)
			if err != nil {
				return "unknown", "打开 audit.log 失败: " + shortErr(err)
			}
			_, err = f.Seek(before.Size(), io.SeekStart)
			if err != nil {
				_ = f.Close()
				return "unknown", "定位 audit.log 偏移失败: " + shortErr(err)
			}
			data, err := io.ReadAll(io.LimitReader(f, auditProbeMaxReadBytes))
			_ = f.Close()
			if err != nil {
				return "unknown", "读取 audit.log 失败: " + shortErr(err)
			}
			if !bytes.Contains(data, []byte(token)) {
				return "failed", "audit.log 新增内容中未发现受控测试事件"
			}
			execs, _, _ := behavior.ParseAuditLog(data)
			for _, e := range execs {
				if strings.Contains(e.Cmdline, token) {
					return "passed", ""
				}
			}
			return "failed", "受控测试事件无法被 Agent 解析器还原为 ExecEvent"
		}
		wait := time.Until(deadline)
		if wait <= 0 {
			return "failed", "等待 audit.log 写入受控测试事件超时"
		}
		if wait > 50*time.Millisecond {
			wait = 50 * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-probeCtx.Done():
			timer.Stop()
			return "failed", "受控验证超时"
		case <-timer.C:
		}
	}
}

func auditProbeToken(now time.Time) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "SENTINEL_AUDIT_PROBE_" + strconv.FormatInt(now.UnixNano(), 10) + "_" + hex.EncodeToString(b[:])
}

// auditSourceState 将 Audit 专用健康状态映射到采集源状态。
// LastEvent 由调用方使用真实事件时间，不使用心跳轮询时间冒充。
func auditStateFromSource(state string) string {
	switch state {
	case "ok":
		return "healthy"
	case "partial", "unavailable", "overloaded", "disabled":
		return state
	default:
		return "unknown"
	}
}

func auditSourceState(ah model.AuditHealth) (string, string) {
	switch ah.State {
	case "healthy":
		return "ok", ah.Reason
	case "disabled":
		return "disabled", ah.Reason
	case "partial":
		return "partial", ah.Reason
	case "overloaded":
		return "overloaded", ah.Reason
	case "unavailable":
		return "unavailable", ah.Reason
	case "tampered", "unknown":
		return "degraded", ah.Reason
	default:
		return "degraded", ah.Reason
	}
}

func appendAuditReason(reason *string, add string) {
	if add == "" {
		return
	}
	if *reason == "" {
		*reason = add
		return
	}
	*reason += "; " + add
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(err.Error())
	if len(s) > 120 {
		s = s[:120] + "..."
	}
	return s
}

func auditdRunning(root *fsutil.Root) bool {
	if root == nil {
		return false
	}
	entries, err := root.ReadDir("/proc")
	if err != nil {
		return false
	}
	limit := 4096
	for _, e := range entries {
		if limit <= 0 {
			break
		}
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		limit--
		comm, err := root.ReadString("/proc/" + e.Name() + "/comm")
		if err == nil && strings.TrimSpace(comm) == "auditd" {
			return true
		}
	}
	return false
}

func auditRulesVersion(root *fsutil.Root, path string) string {
	if root == nil || path == "" {
		return ""
	}
	data, err := root.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256Hex(data)
	if len(sum) > 16 {
		return sum[:16]
	}
	return sum
}

// auditKernelStatus 解析 auditctl -s 的逐字段结果：每个字段独立校验，
// 缺失/格式异常时对应 Valid=false，绝不把 0 值当作"没有积压/没有丢失"。
type auditKernelStatus struct {
	Enabled           int
	EnabledValid      bool
	Backlog           int64
	BacklogValid      bool
	BacklogLimit      int64
	BacklogLimitValid bool
	Lost              int64
	LostValid         bool
	ParseErrors       []string
}

func parseAuditctlStatusFields(data []byte) auditKernelStatus {
	var st auditKernelStatus
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 2 {
			st.ParseErrors = append(st.ParseErrors, "字段缺少取值: "+strings.TrimSpace(line))
			continue
		}
		switch fields[0] {
		case "enabled":
			if n, err := strconv.Atoi(fields[1]); err == nil {
				st.Enabled, st.EnabledValid = n, true
			} else {
				st.ParseErrors = append(st.ParseErrors, "enabled 取值非法: "+fields[1])
			}
		case "backlog":
			if n, err := strconv.ParseInt(fields[1], 10, 64); err == nil && n >= 0 {
				st.Backlog, st.BacklogValid = n, true
			} else {
				st.ParseErrors = append(st.ParseErrors, "backlog 取值非法: "+fields[1])
			}
		case "backlog_limit":
			if n, err := strconv.ParseInt(fields[1], 10, 64); err == nil && n >= 0 {
				st.BacklogLimit, st.BacklogLimitValid = n, true
			} else {
				st.ParseErrors = append(st.ParseErrors, "backlog_limit 取值非法: "+fields[1])
			}
		case "lost":
			if n, err := strconv.ParseInt(fields[1], 10, 64); err == nil && n >= 0 {
				st.Lost, st.LostValid = n, true
			} else {
				st.ParseErrors = append(st.ParseErrors, "lost 取值非法: "+fields[1])
			}
		}
	}
	return st
}

// auditInvalidFields 列出不可读/缺失的内核状态字段，便于在健康原因中明确缺失范围。
func auditInvalidFields(ah *model.AuditHealth) []string {
	var out []string
	if !ah.EnabledValid {
		out = append(out, "enabled")
	}
	if !ah.BacklogValid {
		out = append(out, "backlog")
	}
	if !ah.BacklogLimitValid {
		out = append(out, "backlog_limit")
	}
	if !ah.LostValid {
		out = append(out, "lost")
	}
	if !ah.RulesValid {
		out = append(out, "rules")
	}
	return out
}

type auditRule struct {
	action    string
	list      string
	arch      string
	syscalls  map[string]bool
	key       string
	watchPath string
	perms     string
	raw       string
}

type auditExpectation struct {
	desc      string
	syscall   string
	arch      string
	watchPath string
	perms     string
	key       string
}

// parseAuditctlRules 兼容包装：忽略逐行解析错误，仅返回可解析规则（测试与旧调用使用）。
func parseAuditctlRules(data []byte) []auditRule {
	rules, _ := parseAuditctlRulesStrict(data)
	return rules
}

// parseAuditctlRulesStrict 解析 auditctl -l 输出并返回无法解析的行。
// 有无法解析行时调用方必须将规则状态判为 unknown，不能把部分解析结果当作完整有效规则集。
func parseAuditctlRulesStrict(data []byte) ([]auditRule, []string) {
	var out []auditRule
	var parseErrs []string
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r, ok := parseAuditRuleLine(line)
		if !ok {
			if len(parseErrs) < 10 {
				parseErrs = append(parseErrs, line)
			}
			continue
		}
		out = append(out, r)
	}
	return out, parseErrs
}

func parseAuditRuleLine(line string) (auditRule, bool) {
	r := auditRule{raw: line, syscalls: map[string]bool{}}
	fields := strings.Fields(line)
	recognized := false
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "-a", "-A":
			if i+1 < len(fields) {
				parts := strings.SplitN(fields[i+1], ",", 2)
				r.action = parts[0]
				if len(parts) > 1 {
					r.list = parts[1]
				}
				recognized = true
				i++
			}
		case "-w":
			if i+1 < len(fields) {
				r.watchPath = fields[i+1]
				recognized = true
				i++
			}
		case "-p", "-k":
			if i+1 < len(fields) {
				if fields[i] == "-p" {
					r.perms = fields[i+1]
				} else {
					r.key = fields[i+1]
				}
				recognized = true
				i++
			}
		case "-S":
			if i+1 < len(fields) {
				for _, s := range strings.Split(fields[i+1], ",") {
					if s != "" {
						r.syscalls[s] = true
					}
				}
				recognized = true
				i++
			}
		case "-F":
			if i+1 < len(fields) {
				kv := strings.SplitN(fields[i+1], "=", 2)
				if len(kv) == 2 {
					switch kv[0] {
					case "arch":
						r.arch = kv[1]
					case "key":
						r.key = kv[1]
					case "path":
						r.watchPath = kv[1]
					case "perm":
						r.perms = kv[1]
					}
					recognized = true
				}
				i++
			}
		}
	}
	if !recognized || (r.action == "" && r.watchPath == "" && len(r.syscalls) == 0) {
		return auditRule{}, false
	}
	return r, true
}

// effectiveRuleDigest 计算有效规则集的顺序无关摘要（与部署规则文件摘要分离，不得混用）。
func effectiveRuleDigest(rules []auditRule) string {
	if len(rules) == 0 {
		return ""
	}
	lines := make([]string, 0, len(rules))
	for _, r := range rules {
		lines = append(lines, r.raw)
	}
	sort.Strings(lines)
	h := sha256.New()
	for _, l := range lines {
		_, _ = h.Write([]byte(l))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func expectedAuditRules(arch string) []auditExpectation {
	out := []auditExpectation{
		{desc: "execve b64", syscall: "execve", arch: "b64", key: "sentinel_exec"},
		{desc: "execveat b64", syscall: "execveat", arch: "b64", key: "sentinel_exec"},
		{desc: "connect b64", syscall: "connect", arch: "b64", key: "sentinel_net"},
		{desc: "accept b64", syscall: "accept", arch: "b64", key: "sentinel_net"},
		{desc: "accept4 b64", syscall: "accept4", arch: "b64", key: "sentinel_net"},
		{desc: "bind b64", syscall: "bind", arch: "b64", key: "sentinel_net"},
		{desc: "passwd", watchPath: "/etc/passwd", perms: "w", key: "sentinel_file"},
		{desc: "shadow", watchPath: "/etc/shadow", perms: "w", key: "sentinel_file"},
		{desc: "sudoers", watchPath: "/etc/sudoers", perms: "w", key: "sentinel_file"},
		{desc: "cron.d", watchPath: "/etc/cron.d/", perms: "w", key: "sentinel_file"},
		{desc: "systemd", watchPath: "/etc/systemd/system/", perms: "w", key: "sentinel_file"},
		{desc: "ld.so.preload", watchPath: "/etc/ld.so.preload", perms: "w", key: "sentinel_file"},
	}
	if arch == "amd64" || arch == "386" {
		out = append(out,
			auditExpectation{desc: "execve b32", syscall: "execve", arch: "b32", key: "sentinel_exec"},
			auditExpectation{desc: "connect b32", syscall: "connect", arch: "b32", key: "sentinel_net"},
			auditExpectation{desc: "bind b32", syscall: "bind", arch: "b32", key: "sentinel_net"},
		)
	}
	if arch == "arm64" {
		out = append(out,
			auditExpectation{desc: "execve arm64", syscall: "execve", arch: "c00000b7", key: "sentinel_exec"},
			auditExpectation{desc: "execveat arm64", syscall: "execveat", arch: "c00000b7", key: "sentinel_exec"},
			auditExpectation{desc: "connect arm64", syscall: "connect", arch: "c00000b7", key: "sentinel_net"},
			auditExpectation{desc: "bind arm64", syscall: "bind", arch: "c00000b7", key: "sentinel_net"},
		)
	}
	return out
}

func evaluateAuditRules(expected []auditExpectation, rules []auditRule) (matched int, missing, conflicts, never []string) {
	never = collectNeverRules(rules)
	for _, exp := range expected {
		found := false
		for _, r := range rules {
			if r.key != exp.key {
				continue
			}
			if exp.syscall != "" && r.action != "always" {
				continue
			}
			if exp.syscall != "" {
				if r.arch != exp.arch || !r.syscalls[exp.syscall] {
					continue
				}
			}
			if exp.watchPath != "" {
				if r.watchPath != exp.watchPath || !strings.Contains(r.perms, exp.perms) {
					continue
				}
			}
			found = true
			break
		}
		if found {
			matched++
		} else {
			missing = append(missing, exp.desc)
		}
	}
	for _, r := range rules {
		if r.key != "" && (r.key == "sentinel_exec" || r.key == "sentinel_file" || r.key == "sentinel_net") &&
			r.action != "" && r.action != "always" {
			conflicts = append(conflicts, r.raw)
		}
	}
	return
}

func collectNeverRules(rules []auditRule) []string {
	var out []string
	for _, r := range rules {
		if r.action == "never" {
			out = append(out, r.raw)
		}
	}
	return out
}

// buildModuleCoverage 生成按模块拆分的检测能力/覆盖报告。
func buildModuleCoverage(now time.Time, root *fsutil.Root, opt Options, cs model.CollectStatus, ah model.AuditHealth, procRes behavior.ProcScanResult, sb model.SensitiveBaselineStatus) []model.ModuleCoverage {
	sourceHealth := func(st model.SourceStatus) string {
		switch st.State {
		case "ok":
			return model.HealthHealthy
		case "partial", "degraded", "unavailable", "overloaded", "disabled":
			return st.State
		default:
			return "unknown"
		}
	}
	modules := []model.ModuleCoverage{
		{
			Module:     "audit",
			Configured: opt.AuditEnabled && root != nil && root.IsLive(),
			Supported:  ah.KernelEnabled && ah.AuditdRunning,
			Effective:  ah.State == "healthy",
			Health:     ah.State,
			Scope:      fmt.Sprintf("有效规则 %d/%d，架构 %s，内核 enabled=%v", ah.MatchedRules, ah.ExpectedRules, ah.Architecture, ah.KernelEnabled),
			Gaps:       append(append([]string(nil), ah.MissingRules...), append(ah.ConflictingRules, ah.NeverRules...)...),
		},
		{
			Module:        "process",
			Configured:    true,
			Supported:     cs.ProcessSource.State == "ok",
			Effective:     cs.ProcessSource.State == "ok",
			Health:        sourceHealth(cs.ProcessSource),
			Scope:         "/proc 进程快照与父子链规则",
			Gaps:          gapFromReason(cs.ProcessSource.Reason),
			LastSuccessAt: cs.ProcessSource.LastEvent,
		},
		{
			Module:     "file",
			Configured: opt.AuditEnabled && root != nil && root.IsLive(),
			Supported:  ah.KernelEnabled,
			Effective:  cs.FileSource.State == "ok" || cs.FileSource.State == "partial",
			Health:     sourceHealth(cs.FileSource),
			Scope:      "Audit 高价值路径文件事件（见 deploy/sentinel-audit.rules）",
			Gaps:       gapFromReason(cs.FileSource.Reason),
		},
		{
			Module:     "network",
			Configured: opt.AuditEnabled && root != nil && root.IsLive(),
			Supported:  ah.KernelEnabled,
			Effective:  cs.NetworkSource.State == "ok" || cs.NetworkSource.State == "partial",
			Health:     sourceHealth(cs.NetworkSource),
			Scope:      "Audit connect/accept/bind 与进程身份关联",
			Gaps:       gapFromReason(cs.NetworkSource.Reason),
		},
		{
			Module:        "proc_state",
			Configured:    opt.ProcState && root != nil && root.IsLive(),
			Supported:     opt.ProcState && root != nil && root.IsLive(),
			Effective:     procRes.LastSnapshotComplete,
			Health:        procStateHealth(procRes),
			Scope:         "服务进程 maps/fd/fdinfo 深度检查（受资源预算约束）",
			Gaps:          procFailReasons(procRes.FailReasons),
			LastSuccessAt: procRes.LastSnapshotAt,
		},
		{
			Module:        "persistence",
			Configured:    true,
			Supported:     root != nil,
			Effective:     root != nil,
			Health:        model.HealthHealthy,
			Scope:         "周期持久化状态检查（cron/systemd .service/.timer/drop-in/profile/ld.so.preload/PAM/sshrc/authorized_keys）",
			Gaps:          []string{"未覆盖 at 作业、systemd generator、容器镜像内持久化及内核级 rootkit"},
			LastSuccessAt: now,
		},
		{
			Module:        "sensitive_integrity",
			Configured:    sb.State != "disabled",
			Supported:     root != nil && root.IsLive(),
			Effective:     sb.State == "healthy" || sb.State == "partial" || sb.State == "mismatch",
			Health:        sb.State,
			Scope:         "审批初始化的敏感文件 SHA-256 基线（有界读取；不做全量 FIM）",
			Gaps:          appendSensitiveCoverageGaps(sb),
			LastSuccessAt: sb.LastSuccessAt,
		},
	}
	return modules
}

func appendSensitiveCoverageGaps(sb model.SensitiveBaselineStatus) []string {
	gaps := []string{"仅核验审批清单内的敏感文件，非全量 FIM；本地基线无法抵抗可同时修改基线的本机 root"}
	if sb.Reason != "" {
		gaps = append(gaps, sb.Reason)
	}
	if len(sb.Errors) > 0 {
		gaps = append(gaps, sb.Errors...)
	}
	return gaps
}

func gapFromReason(reason string) []string {
	if strings.TrimSpace(reason) == "" {
		return nil
	}
	return []string{reason}
}

func procFailReasons(reasons map[string]string) []string {
	if len(reasons) == 0 {
		return nil
	}
	keys := make([]string, 0, len(reasons))
	for k := range reasons {
		keys = append(keys, k)
	}
	// 有界排序，避免 map 迭代顺序不稳定；只取前 10 条用于健康展示。
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	out := make([]string, 0, 10)
	for _, k := range keys {
		if len(out) >= 10 {
			break
		}
		out = append(out, k+": "+reasons[k])
	}
	return out
}

func procStateHealth(res behavior.ProcScanResult) string {
	if !res.LastSnapshotComplete {
		return model.HealthPartial
	}
	if res.Partial || res.Truncated {
		return model.HealthPartial
	}
	return model.HealthHealthy
}
