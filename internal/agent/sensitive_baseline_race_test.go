package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSensitiveBaselineRejectsSymlink(t *testing.T) {
	root, stateDir := setupSensitiveBaselineFixture(t, map[string]string{
		"/etc/passwd": "root:x:0:0\n",
	})
	real := root.Path("/etc/real-passwd")
	if err := os.WriteFile(real, []byte("root:x:0:0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := root.Path("/etc/shadow")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("当前平台无法创建符号链接（需权限）: %v", err)
	}
	m := newSensitiveBaselineMonitor(root, stateDir, "h1", []string{"/etc/passwd", "/etc/shadow"}, time.Minute, true)
	if err := m.Init("alice", time.Now()); err == nil {
		t.Fatal("符号链接目标必须被拒绝，不得自动建立基线")
	}
}

func TestSensitiveBaselineUnstableReadNotHealthy(t *testing.T) {
	root, stateDir := setupSensitiveBaselineFixture(t, map[string]string{
		"/etc/passwd": "root:x:0:0\n",
	})
	now := time.Now()
	m := newSensitiveBaselineMonitor(root, stateDir, "h1", []string{"/etc/passwd"}, time.Minute, true)
	if err := m.Init("alice", now); err != nil {
		t.Fatal(err)
	}
	// 在读取与第二次 fstat 之间修改文件，模拟读取竞态。
	sensitiveHashMidHook = func() {
		_ = os.WriteFile(root.Path("/etc/passwd"), []byte("root:x:0:0\nattacker:x:0:0\n"), 0o644)
	}
	defer func() { sensitiveHashMidHook = nil }()
	evs, st := m.Observe(now.Add(2 * time.Minute))
	sensitiveHashMidHook = nil
	if len(evs) != 0 {
		t.Fatalf("unstable 不应伪造成篡改事件: %+v", evs)
	}
	if st.State != "partial" || st.UnstableFiles != 1 || st.SuccessfulFiles != 0 || !st.LastSuccessAt.IsZero() {
		t.Fatalf("读取期间变化必须标记 unstable/partial 且不得判成功: %+v", st)
	}
	if len(st.Errors) == 0 || !strings.Contains(strings.Join(st.Errors, ";"), "unstable") {
		t.Fatalf("错误列表应包含 unstable 原因: %+v", st.Errors)
	}
}

func TestSensitiveBaselineMetadataMismatchAndBudgetStats(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 权限位语义与 POSIX 不同，跳过权限变化测试")
	}
	root, stateDir := setupSensitiveBaselineFixture(t, map[string]string{
		"/etc/passwd": "root:x:0:0\n",
		"/etc/group":  "root:x:0:\n",
	})
	now := time.Now()
	m := newSensitiveBaselineMonitor(root, stateDir, "h1", []string{"/etc/passwd", "/etc/group"}, time.Minute, true)
	if err := m.Init("alice", now); err != nil {
		t.Fatal(err)
	}
	// 内容不变仅修改权限 → 必须判 mismatch。
	if err := os.Chmod(root.Path("/etc/passwd"), 0o666); err != nil {
		t.Fatal(err)
	}
	evs, st := m.Observe(now.Add(2 * time.Minute))
	if st.State != "mismatch" || len(evs) != 1 || len(st.Mismatches) != 1 {
		t.Fatalf("权限变化应判 mismatch: %+v events=%+v", st, evs)
	}
	if !strings.Contains(evs[0].Detail, "权限") {
		t.Fatalf("事件详情应说明权限变化: %s", evs[0].Detail)
	}

	// 预算：MaxFiles=1 且两个文件 → 尝试 1、跳过 1、partial、不标记成功。
	m2 := newSensitiveBaselineMonitor(root, t.TempDir(), "h2", []string{"/etc/passwd", "/etc/group"}, time.Minute, true)
	if err := m2.Init("alice", now); err != nil {
		t.Fatal(err)
	}
	m2.budget.MaxFiles = 1
	_, st2 := m2.Observe(now.Add(2 * time.Minute))
	if st2.AttemptedFiles != 1 || st2.SkippedFiles != 1 || st2.State != "partial" || !st2.LastSuccessAt.IsZero() {
		t.Fatalf("文件数量预算应正确计数并降级: %+v", st2)
	}
	if st2.SuccessfulFiles != 1 || st2.ElapsedMS < 0 {
		t.Fatalf("成功计数/耗时统计异常: %+v", st2)
	}

	// 文件读取失败：FailedFiles 计数并 partial。
	missingRoot, missingState := setupSensitiveBaselineFixture(t, map[string]string{"/etc/passwd": "root:x:0:0\n"})
	m3 := newSensitiveBaselineMonitor(missingRoot, missingState, "h3", []string{"/etc/passwd"}, time.Minute, true)
	if err := m3.Init("alice", now); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(missingRoot.Path("/etc/passwd")); err != nil {
		t.Fatal(err)
	}
	_, st3 := m3.Observe(now.Add(2 * time.Minute))
	if st3.State != "partial" || st3.FailedFiles != 1 || st3.SuccessfulFiles != 0 || !st3.LastSuccessAt.IsZero() {
		t.Fatalf("读取失败必须 partial 并计数: %+v", st3)
	}
}

func TestSensitiveBaselineSingleFileBudget(t *testing.T) {
	root, stateDir := setupSensitiveBaselineFixture(t, map[string]string{"/etc/passwd": "root:x:0:0\n"})
	now := time.Now()
	m := newSensitiveBaselineMonitor(root, stateDir, "h1", []string{"/etc/passwd"}, time.Minute, true)
	if err := m.Init("alice", now); err != nil {
		t.Fatal(err)
	}
	m.budget.MaxFileBytes = 4
	_, st := m.Observe(now.Add(2 * time.Minute))
	if st.State != "partial" || st.FailedFiles != 1 || !st.LastSuccessAt.IsZero() {
		t.Fatalf("单文件超过字节预算必须失败并降级: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(stateDir, sensitiveBaselineFileName)); err != nil {
		t.Fatalf("基线文件应保持不变: %v", err)
	}
}
