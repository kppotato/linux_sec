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
