package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func syntheticAuditctlRules(arch string) []byte {
	var lines []string
	for _, e := range expectedAuditRules(arch) {
		if e.syscall != "" {
			lines = append(lines, fmt.Sprintf("-a always,exit -F arch=%s -S %s -F key=%s", e.arch, e.syscall, e.key))
		} else {
			lines = append(lines, fmt.Sprintf("-w %s -p wa -k %s", e.watchPath, e.key))
		}
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func TestAuditRuleVerificationMissingNeverAndArchitectures(t *testing.T) {
	full := syntheticAuditctlRules("amd64")
	rules := parseAuditctlRules(full)
	expected := expectedAuditRules("amd64")
	matched, missing, conflicts, never := evaluateAuditRules(expected, rules)
	if matched != len(expected) || len(missing) != 0 || len(conflicts) != 0 || len(never) != 0 {
		t.Fatalf("完整规则应全部匹配: matched=%d expected=%d missing=%v conflicts=%v never=%v", matched, len(expected), missing, conflicts, never)
	}
	// 删除 execve b32 规则，应识别出关键规则缺失。
	lines := strings.Split(strings.TrimSpace(string(full)), "\n")
	filtered := make([]string, 0, len(lines))
	for _, l := range lines {
		if !strings.Contains(l, "-F arch=b32 -S execve ") {
			filtered = append(filtered, l)
		}
	}
	_, missing, _, _ = evaluateAuditRules(expected, parseAuditctlRules([]byte(strings.Join(filtered, "\n"))))
	if len(missing) != 1 || missing[0] != "execve b32" {
		t.Fatalf("应识别 execve b32 缺失: %v", missing)
	}
	// never 规则必须显式暴露，不能被 healthy 掩盖。
	withNever := append([]byte(strings.Join(filtered, "\n")+"\n"), []byte("-a never,exit -F arch=b64 -S execve -F key=sentinel_exec\n")...)
	_, _, conflicts, never = evaluateAuditRules(expected, parseAuditctlRules(withNever))
	if len(never) != 1 || len(conflicts) != 1 {
		t.Fatalf("never 与冲突规则未暴露: never=%v conflicts=%v", never, conflicts)
	}
	// arm64 应校验原生 aarch64 ABI 规则。
	armRules := parseAuditctlRules(syntheticAuditctlRules("arm64"))
	matched, missing, _, _ = evaluateAuditRules(expectedAuditRules("arm64"), armRules)
	if matched != len(expectedAuditRules("arm64")) || len(missing) != 0 {
		t.Fatalf("arm64 规则应全部匹配: matched=%d missing=%v", matched, missing)
	}
}

func setupAuditHealthFakeRoot(t *testing.T) (*fsutil.Root, string) {
	t.Helper()
	dir := t.TempDir()
	proc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(proc, "100"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "100", "comm"), []byte("auditd\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return fsutil.NewRoot(dir), logPath
}

func TestAuditHealthMonitorStates(t *testing.T) {
	root, logPath := setupAuditHealthFakeRoot(t)
	tailer := behavior.NewAuditTailer(logPath)
	status := []byte("enabled 1\nfailure 1\nbacklog 0\nbacklog_limit 8192\nlost 0\n")
	rules := syntheticAuditctlRules("amd64")
	live := true
	mon := newAuditHealthMonitor(root, "", 15*time.Second, 5*time.Minute, false)
	mon.live = &live
	var statusOverride, rulesOverride []byte
	mon.command = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-s" {
			if statusOverride != nil {
				return statusOverride, nil
			}
			return status, nil
		}
		if rulesOverride != nil {
			return rulesOverride, nil
		}
		return rules, nil
	}
	now := time.Now()
	ah := mon.Observe(now, tailer, nil, 12)
	if ah.State != "healthy" || !ah.KernelEnabled || !ah.AuditdRunning || ah.LogGapBytes != 12 {
		t.Fatalf("健康状态应基于内核/auditd/有效规则判定: %+v", ah)
	}
	if ah.MatchedRules != ah.ExpectedRules || ah.ExpectedRules == 0 {
		t.Fatalf("有效规则未全部匹配: %+v", ah)
	}
	// audit_lost 增长应触发 overloaded，并与日志缺口字节独立记账。
	statusOverride = []byte("enabled 1\nfailure 1\nbacklog 0\nbacklog_limit 8192\nlost 7\n")
	ah = mon.Observe(now.Add(20*time.Second), tailer, nil, 99)
	if ah.State != "overloaded" || ah.LostDelta != 7 || ah.LogGapBytes != 99 {
		t.Fatalf("内核 lost 增长应触发 overloaded 且不与日志缺口混淆: %+v", ah)
	}
	// 规则缺失应进入 tampered。
	statusOverride = nil
	rulesOverride = []byte("-a always,exit -F arch=b64 -S connect -F key=sentinel_net\n")
	ah = mon.Observe(now.Add(40*time.Second), tailer, nil, 0)
	if ah.State != "tampered" || len(ah.MissingRules) == 0 {
		t.Fatalf("规则缺失应进入 tampered: %+v", ah)
	}
	// 缓存期内重复 Observe 不应重跑外部命令。
	calls := 0
	mon.command = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		calls++
		return rules, nil
	}
	_ = mon.Observe(now.Add(41*time.Second), tailer, nil, 0)
	if calls != 0 {
		t.Fatalf("缓存周期内不应重复执行 auditctl: calls=%d", calls)
	}
}

func TestAuditHealthCanaryProbe(t *testing.T) {
	root, logPath := setupAuditHealthFakeRoot(t)
	tailer := behavior.NewAuditTailer(logPath)
	live := true
	mon := newAuditHealthMonitor(root, "", 15*time.Second, 5*time.Minute, true)
	mon.live = &live
	mon.command = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-s" {
			return []byte("enabled 1\nbacklog 0\nbacklog_limit 8192\nlost 0\n"), nil
		}
		return syntheticAuditctlRules("amd64"), nil
	}
	var probeErr error
	mon.probeExec = func(_ context.Context, _ string, args ...string) error {
		if probeErr != nil {
			return probeErr
		}
		if len(args) < 1 {
			return fmt.Errorf("缺少探针 token")
		}
		token := args[0]
		line := fmt.Sprintf(`type=SYSCALL msg=audit(1700000100.000:1): arch=c000003e syscall=59 success=yes exit=0 a0=0 pid=100 ppid=1 uid=0 euid=0 comm="true" exe="/bin/true"`+"\n"+
			`type=EXECVE msg=audit(1700000100.000:1): argc=2 a0="true" a1="%s"`+"\n", token)
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.WriteString(line)
		return err
	}
	ah := mon.Observe(time.Now(), tailer, nil, 0)
	if ah.State != "healthy" || ah.ProbeState != "passed" {
		t.Fatalf("受控测试事件应通过端到端验证: %+v", ah)
	}
	mon.lastProbe = time.Time{}
	probeErr = fmt.Errorf("probe blocked")
	ah = mon.Observe(time.Now().Add(10*time.Minute), tailer, nil, 0)
	if ah.ProbeState != "failed" || ah.State != "partial" {
		t.Fatalf("探针失败应降级为 partial: %+v", ah)
	}
}

func TestAuditHealthCoverageAndEvaluateCollectHealth(t *testing.T) {
	cs := model.CollectStatus{
		ProcessSource: model.SourceStatus{State: "ok"},
		FileSource:    model.SourceStatus{State: "degraded"},
		NetworkSource: model.SourceStatus{State: "degraded"},
		Audit: &model.AuditHealth{
			State:         "tampered",
			KernelEnabled: true,
			AuditdRunning: true,
			ExpectedRules: 10,
			MatchedRules:  8,
			MissingRules:  []string{"execve b32"},
			ProbeState:    "failed",
			ProbeReason:   "未发现受控测试事件",
		},
	}
	root, _ := setupAuditHealthFakeRoot(t)
	opt := Options{AuditEnabled: true, ProcState: true}
	coverage := buildModuleCoverage(time.Now(), root, opt, cs, *cs.Audit, behavior.ProcScanResult{LastSnapshotComplete: true}, model.SensitiveBaselineStatus{State: "uninitialized"})
	byModule := map[string]model.ModuleCoverage{}
	for _, c := range coverage {
		byModule[c.Module] = c
	}
	if len(coverage) != 7 || byModule["audit"].Health != "tampered" || len(byModule["audit"].Gaps) == 0 {
		t.Fatalf("覆盖率报告应包含审计缺口: %+v", coverage)
	}
	if byModule["sensitive_integrity"].Health != "uninitialized" || len(byModule["sensitive_integrity"].Gaps) == 0 {
		t.Fatalf("敏感文件完整性覆盖率应显式暴露未初始化与边界: %+v", byModule["sensitive_integrity"])
	}
	health, reasons := EvaluateCollectHealth(&cs, nil, false, false)
	if health != model.HealthPartial || len(reasons) < 2 {
		t.Fatalf("规则篡改与探针失败应进入 partial 并列出原因: health=%s reasons=%v", health, reasons)
	}
	cs.Audit.State = "overloaded"
	health, _ = EvaluateCollectHealth(&cs, nil, false, false)
	if health != model.HealthOverloaded || !cs.DegradedNow() {
		t.Fatalf("Audit overloaded 应进入 overloaded 且判定采集不完整: %s", health)
	}
}

func TestAuditKernelLostAndLogGapMetricsAreSeparate(t *testing.T) {
	dir := t.TempDir()
	writeFakeSelfProc(t, dir, 64, 100, 50)
	sys := filepath.Join(dir, "proc", "sys", "kernel")
	if err := os.MkdirAll(sys, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sys, "audit_backlog"), []byte("3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sys, "audit_backlog_limit"), []byte("8192\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sys, "audit_lost"), []byte("17\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	orig := readAuditKernelStatsFn
	readAuditKernelStatsFn = func(_ *fsutil.Root) (int64, int64, int64) { return 3, 8192, 17 }
	defer func() { readAuditKernelStatsFn = orig }()
	rm := NewResourceManager(fsutil.NewRoot(dir), testLimits(), true)
	st := rm.SampleWithProfile(time.Now(), 0, 100, 0, 0, 0, 10*time.Millisecond, 10, 0, SampleProfile{
		AuditLogGapBytes: 12345,
		AuditLostDelta:   2,
	})
	if st.AuditBacklog != 3 || st.AuditBacklogLimit != 8192 || st.AuditLost != 17 || st.AuditLostDelta != 2 || st.AuditLogGapBytes != 12345 {
		t.Fatalf("内核审计统计与日志缺口字节必须分离: backlog=%d limit=%d lost=%d delta=%d gap=%d",
			st.AuditBacklog, st.AuditBacklogLimit, st.AuditLost, st.AuditLostDelta, st.AuditLogGapBytes)
	}
}

func TestAuditStatusFieldValidityAndMissingFields(t *testing.T) {
	root, logPath := setupAuditHealthFakeRoot(t)
	tailer := behavior.NewAuditTailer(logPath)
	live := true
	mon := newAuditHealthMonitor(root, "", 15*time.Second, 5*time.Minute, false)
	mon.live = &live
	rules := syntheticAuditctlRules("amd64")
	statusOut := []byte("enabled 1\nfailure 1\npid 123\nrate_limit 0\nloginuid_immutable 0 unlocked\n")
	mon.command = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-s" {
			return statusOut, nil
		}
		return rules, nil
	}
	orig := readAuditKernelStatsValidFn
	readAuditKernelStatsValidFn = func(_ *fsutil.Root) (int64, int64, int64, bool, bool, bool) {
		return 0, 0, 0, false, false, false
	}
	defer func() { readAuditKernelStatsValidFn = orig }()

	now := time.Now()
	ah := mon.Observe(now, tailer, nil, 0)
	if ah.State != "partial" || !ah.EnabledValid || ah.BacklogValid || ah.BacklogLimitValid || ah.LostValid {
		t.Fatalf("缺失 backlog/backlog_limit/lost 不得判 healthy，应 partial 且字段无效: %+v", ah)
	}
	if !strings.Contains(ah.Reason, "backlog") || !strings.Contains(ah.Reason, "lost") {
		t.Fatalf("健康原因应明确缺失字段: %s", ah.Reason)
	}
	if !ah.RulesValid || ah.RuleCheckStatus != "ok" || ah.RuleCheckTime.IsZero() || ah.StatusReadAt.IsZero() {
		t.Fatalf("规则有效性与检查时间应正确记录: %+v", ah)
	}

	// enabled 字段缺失/非法：无法确认内核状态，必须 unknown。
	statusOut = []byte("enabled abc\nbacklog 1\nbacklog_limit 8192\nlost 0\n")
	ah = mon.Observe(now.Add(20*time.Second), tailer, nil, 0)
	if ah.State != "unknown" || ah.EnabledValid || ah.KernelEnabled {
		t.Fatalf("enabled 缺失或非法必须 unknown: %+v", ah)
	}

	// auditctl -s 执行失败且 /proc 不可读：unknown，不能用 0 值代表正常。
	mon.command = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-s" {
			return nil, fmt.Errorf("exit status 1: permission denied")
		}
		return rules, nil
	}
	ah = mon.Observe(now.Add(40*time.Second), tailer, nil, 0)
	if ah.State != "unknown" || ah.EnabledValid || ah.BacklogValid || !strings.Contains(ah.StatusError, "permission denied") {
		t.Fatalf("auditctl -s 权限不足应 unknown 并保留原始错误: %+v", ah)
	}
}

func TestAuditRuleReadFailureIsUnknownNotEmptyRules(t *testing.T) {
	root, logPath := setupAuditHealthFakeRoot(t)
	tailer := behavior.NewAuditTailer(logPath)
	live := true
	mon := newAuditHealthMonitor(root, "", 15*time.Second, 5*time.Minute, false)
	mon.live = &live
	status := []byte("enabled 1\nbacklog 0\nbacklog_limit 8192\nlost 0\n")
	rules := syntheticAuditctlRules("amd64")
	mon.command = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-s" {
			return status, nil
		}
		return rules, nil
	}
	now := time.Now()
	if ah := mon.Observe(now, tailer, nil, 0); ah.State != "healthy" || ah.RuleCheckStatus != "ok" {
		t.Fatalf("完整规则应 healthy: %+v", ah)
	}

	// auditctl 不存在 / 权限不足 / immutable 无法读取：unknown，不能根据空输出判篡改。
	for _, msg := range []string{"exec: \"auditctl\": executable file not found in $PATH", "exit status 1: Operation not permitted", "exit status 4: permission denied"} {
		mon.command = func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "-s" {
				return status, nil
			}
			return nil, fmt.Errorf("%s", msg)
		}
		ah := mon.Observe(now.Add(30*time.Second), tailer, nil, 0)
		if ah.State != "unknown" || ah.RulesValid || ah.RuleCheckStatus != "unknown" || ah.RuleReadError == "" {
			t.Fatalf("规则读取失败必须 unknown（%s）: %+v", msg, ah)
		}
	}

	// 成功读取但输出无法解析：unknown。
	mon.command = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-s" {
			return status, nil
		}
		return []byte("garbage line without recognized audit rule tokens\n"), nil
	}
	ah := mon.Observe(now.Add(60*time.Second), tailer, nil, 0)
	if ah.State != "unknown" || ah.RulesValid || !strings.Contains(ah.RuleReadError, "无法解析") {
		t.Fatalf("规则输出无法解析必须 unknown: %+v", ah)
	}
}

func TestAuditRuleMissingVsTamperedAndDigests(t *testing.T) {
	root, logPath := setupAuditHealthFakeRoot(t)
	tailer := behavior.NewAuditTailer(logPath)
	rulesPath := filepath.Join(root.Dir(), "rules.rules")
	if err := os.WriteFile(rulesPath, []byte("-a always,exit -F arch=b64 -S execve -F key=sentinel_exec\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	live := true
	mon := newAuditHealthMonitor(root, "/rules.rules", 15*time.Second, 5*time.Minute, false)
	mon.live = &live
	status := []byte("enabled 1\nbacklog 0\nbacklog_limit 8192\nlost 0\n")
	rulesOut := syntheticAuditctlRules("amd64")
	mon.command = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-s" {
			return status, nil
		}
		return rulesOut, nil
	}
	now := time.Now()
	ah := mon.Observe(now, tailer, nil, 0)
	if ah.State != "healthy" || ah.RuleCheckStatus != "ok" || ah.RuleFileDigest == "" || ah.EffectiveRuleSetDigest == "" {
		t.Fatalf("规则完整应 healthy 且记录两类摘要: %+v", ah)
	}
	if ah.RuleSetVersion != ah.RuleFileDigest {
		t.Fatalf("兼容字段 RuleSetVersion 应等于 RuleFileDigest: %+v", ah)
	}
	// 部署规则文件变化只改变 RuleFileDigest，不应冒充有效规则集摘要。
	if err := os.WriteFile(rulesPath, []byte("-a always,exit -F arch=b64 -S execve,execveat -F key=sentinel_exec\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ah = mon.Observe(now.Add(20*time.Second), tailer, nil, 0)
	if ah.RuleFileDigest == "" || ah.EffectiveRuleSetDigest == "" || ah.RuleFileDigest == ah.EffectiveRuleSetDigest {
		t.Fatalf("部署规则文件摘要与有效规则集摘要不得混用: %+v", ah)
	}

	// 首次读取即缺少规则：partial（不能证明被篡改），不是 tampered。
	root2, logPath2 := setupAuditHealthFakeRoot(t)
	tailer2 := behavior.NewAuditTailer(logPath2)
	mon2 := newAuditHealthMonitor(root2, "", 15*time.Second, 5*time.Minute, false)
	mon2.live = &live
	mon2.command = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-s" {
			return status, nil
		}
		return []byte("-a always,exit -F arch=b64 -S connect -F key=sentinel_net\n"), nil
	}
	ah2 := mon2.Observe(now, tailer2, nil, 0)
	if ah2.State != "partial" || ah2.RuleCheckStatus != "partial" || len(ah2.MissingRules) == 0 {
		t.Fatalf("首次读取缺少规则应为 partial: %+v", ah2)
	}

	// 之前全部匹配、本次有效规则减少：可证明规则变化 → tampered。
	rulesOut = []byte("-a always,exit -F arch=b64 -S connect -F key=sentinel_net\n")
	ah = mon.Observe(now.Add(40*time.Second), tailer, nil, 0)
	if ah.State != "tampered" || ah.RuleCheckStatus != "tampered" || len(ah.MissingRules) == 0 {
		t.Fatalf("规则较上次核验减少应判 tampered: %+v", ah)
	}

	// 空规则输出（命令成功）：首次场景为 partial，不直接判篡改。
	mon3 := newAuditHealthMonitor(root2, "", 15*time.Second, 5*time.Minute, false)
	mon3.live = &live
	mon3.command = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-s" {
			return status, nil
		}
		return nil, nil
	}
	ah3 := mon3.Observe(now, tailer2, nil, 0)
	if ah3.State != "partial" || ah3.RuleCheckStatus != "partial" || !ah3.RulesValid || ah3.EffectiveRuleSetDigest != "" {
		t.Fatalf("空规则输出首次应 partial 且摘要为空: %+v", ah3)
	}
}

func TestAuditStatusParserFormatCompatibility(t *testing.T) {
	st := parseAuditctlStatusFields([]byte("enabled 2\nfailure 1\npid 42\nrate_limit 0\nbacklog 5\nbacklog_limit 8192\nlost 3\nloginuid_immutable 0 unlocked\n"))
	if !st.EnabledValid || st.Enabled != 2 || !st.BacklogValid || st.Backlog != 5 || !st.BacklogLimitValid || st.BacklogLimit != 8192 || !st.LostValid || st.Lost != 3 {
		t.Fatalf("标准格式应全部解析有效: %+v", st)
	}
	if len(st.ParseErrors) != 0 {
		t.Fatalf("标准格式不应有解析错误: %v", st.ParseErrors)
	}
	st = parseAuditctlStatusFields([]byte("enabled 1\nbacklog x\nlost -1\n"))
	if !st.EnabledValid || st.BacklogValid || st.LostValid || len(st.ParseErrors) != 2 {
		t.Fatalf("非法字段必须标记无效并保留错误: %+v", st)
	}
}
