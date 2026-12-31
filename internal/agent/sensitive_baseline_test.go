package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

func setupSensitiveBaselineFixture(t *testing.T, files map[string]string) (*fsutil.Root, string) {
	t.Helper()
	dir := t.TempDir()
	root := fsutil.NewRoot(dir)
	for p, content := range files {
		full := root.Path(p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root, filepath.Join(dir, "state")
}

func TestSensitiveBaselineInitRequiresApprovalAndRefusesOverwrite(t *testing.T) {
	root, stateDir := setupSensitiveBaselineFixture(t, map[string]string{
		"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
		"/etc/shadow": "root:*:19000:0:99999:7:::\n",
	})
	m := newSensitiveBaselineMonitor(root, stateDir, "host-1", []string{"/etc/passwd", "/etc/shadow"}, time.Minute, true)
	if err := m.Init("", time.Now()); err == nil {
		t.Fatal("无审批人必须禁止初始化基线")
	}
	if err := m.Init("x", time.Now()); err == nil {
		t.Fatal("审批人过短必须拒绝")
	}
	now := time.Now()
	if err := m.Init("alice", now); err != nil {
		t.Fatalf("显式审批初始化应成功: %v", err)
	}
	// 读取已落盘基线，确认审批人与信任锚被记录。
	b, err := m.loadBaseline()
	if err != nil {
		t.Fatalf("基线应可读: %v", err)
	}
	if b.ApprovedBy != "alice" || b.TrustAnchor != sensitiveBaselineTrustAnchor || len(b.Files) != 2 {
		t.Fatalf("基线审批与信任锚字段缺失: %+v", b)
	}
	if !strings.Contains(b.Warning, "root") {
		t.Fatalf("基线必须声明本地信任锚边界: %+v", b)
	}
	// 已存在基线时不得覆盖（避免抹掉审批与偏离证据）。
	raw, err := os.ReadFile(m.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Init("bob", now.Add(time.Minute)); err == nil {
		t.Fatal("已存在基线时必须拒绝覆盖")
	}
	after, err := os.ReadFile(m.path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(after) {
		t.Fatal("拒绝覆盖时基线内容不得改变")
	}
}

func TestSensitiveBaselineObserveLifecycleAndMismatchDedup(t *testing.T) {
	root, stateDir := setupSensitiveBaselineFixture(t, map[string]string{
		"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
		"/etc/shadow": "root:*:19000:0:99999:7:::\n",
	})
	now := time.Now()
	m := newSensitiveBaselineMonitor(root, stateDir, "host-1", []string{"/etc/passwd", "/etc/shadow"}, time.Minute, true)

	// 未初始化时不得把"没有基线"误判为"文件未篡改"。
	evs, st := m.Observe(now)
	if len(evs) != 0 || st.State != "uninitialized" || !st.LastSuccessAt.IsZero() {
		t.Fatalf("未初始化应显式报告 uninitialized 且不得标记核验成功: events=%d status=%+v", len(evs), st)
	}
	if err := m.Init("alice", now); err != nil {
		t.Fatal(err)
	}
	evs, st = m.Observe(now.Add(time.Minute))
	if len(evs) != 0 || st.State != "healthy" || st.Checked != 2 || st.LastSuccessAt.IsZero() {
		t.Fatalf("审批基线后核验应 healthy: events=%d status=%+v", len(evs), st)
	}
	if st.ApprovedBy != "alice" || st.TrustAnchor != sensitiveBaselineTrustAnchor {
		t.Fatalf("状态应透传审批人与信任锚: %+v", st)
	}

	// 篡改 /etc/passwd → 产生 BEH-032，同内容不重复告警。
	passwd := root.Path("/etc/passwd")
	if err := os.WriteFile(passwd, []byte("root:x:0:0:root:/root:/bin/sh\nbackdoor:x:0:0::/root:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	evs, st = m.Observe(now.Add(2 * time.Minute))
	if st.State != "mismatch" || len(st.Mismatches) != 1 || st.Mismatches[0] != "/etc/passwd" {
		t.Fatalf("篡改应报告 mismatch: %+v", st)
	}
	if len(evs) != 1 || evs[0].Rule != "BEH-032" || evs[0].Severity != "critical" {
		t.Fatalf("篡改应产生 BEH-032 Critical 事件: %+v", evs)
	}
	if !strings.Contains(evs[0].Detail, "root") || evs[0].Source != "sensitive-baseline" {
		t.Fatalf("事件必须声明本地基线边界与来源: %+v", evs[0])
	}
	hasApproval := false
	for _, e := range evs[0].Evidence {
		if e.Kind == "approval" && strings.Contains(e.Value, "local_approval") {
			hasApproval = true
		}
	}
	if !hasApproval {
		t.Fatalf("事件证据应包含审批信任锚: %+v", evs[0].Evidence)
	}
	evs, st = m.Observe(now.Add(3 * time.Minute))
	if st.State != "mismatch" || len(evs) != 0 {
		t.Fatalf("同一篡改不应每轮重复告警: events=%d status=%+v", len(evs), st)
	}

	// 恢复为基线内容后，状态恢复 healthy，冷却解除。
	if err := os.WriteFile(passwd, []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, st = m.Observe(now.Add(4 * time.Minute))
	if st.State != "healthy" {
		t.Fatalf("恢复后应回到 healthy: %+v", st)
	}
	if err := os.WriteFile(passwd, []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	evs, _ = m.Observe(now.Add(5 * time.Minute))
	if len(evs) != 1 {
		t.Fatalf("恢复后再次篡改应重新告警: events=%d", len(evs))
	}
}

func TestSensitiveBaselineInvalidBudgetAndDisabled(t *testing.T) {
	root, stateDir := setupSensitiveBaselineFixture(t, map[string]string{
		"/etc/passwd": "root:x:0:0\n",
		"/etc/shadow": "root:*:19000\n",
	})
	now := time.Now()
	m := newSensitiveBaselineMonitor(root, stateDir, "host-1", []string{"/etc/passwd", "/etc/shadow"}, time.Minute, false)
	evs, st := m.Observe(now)
	if len(evs) != 0 || st.State != "disabled" {
		t.Fatalf("关闭时应报告 disabled: %+v", st)
	}
	m.status.State = "uninitialized"
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	evs, st = m.Observe(now)
	if len(evs) != 0 || st.State != "invalid" || st.Reason == "" {
		t.Fatalf("损坏基线应报告 invalid 且不伪造告警: events=%d status=%+v", len(evs), st)
	}
	if err := os.Remove(m.path); err != nil {
		t.Fatal(err)
	}
	if err := m.Init("alice", now); err != nil {
		t.Fatal(err)
	}
	// 预算不足 1 个文件：必须显式 partial，不得宣称 healthy。
	m.budget.MaxFiles = 1
	evs, st = m.Observe(now.Add(2 * time.Minute))
	if len(evs) != 0 || st.State != "partial" || st.Checked != 1 || st.Reason == "" {
		t.Fatalf("哈希预算不足必须报告 partial: events=%d status=%+v", len(evs), st)
	}
}
