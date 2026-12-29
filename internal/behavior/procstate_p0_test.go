package behavior

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

func makeServiceProc(t *testing.T, dir string, pid int, comm, maps string) {
	t.Helper()
	p := filepath.Join(dir, "proc", fmt.Sprint(pid))
	if err := os.MkdirAll(filepath.Join(p, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[1] = "1"
	fields[19] = fmt.Sprint(pid * 100)
	writeFile(t, dir, fmt.Sprintf("proc/%d/stat", pid), fmt.Sprintf("%d (%s) %s\n", pid, comm, strings.Join(fields, " ")))
	writeFile(t, dir, fmt.Sprintf("proc/%d/comm", pid), comm+"\n")
	writeFile(t, dir, fmt.Sprintf("proc/%d/status", pid), fmt.Sprintf("Name:\t%s\nPPid:\t1\nUid:\t999\t999\t999\t999\nCapEff:\t00000000a80425fb\n", comm))
	writeFile(t, dir, fmt.Sprintf("proc/%d/maps", pid), maps)
}

func TestProcStateTruncatedKeepsBaseline(t *testing.T) {
	dir := t.TempDir()
	// 服务进程 102 预置一个可疑 .so，首轮应告警；后续被预算截断时不得删除其基线。
	suspiciousMaps := "7f000000-7f001000 r-xp 00000000 00:00 0 /tmp/evil.so\n"
	makeServiceProc(t, dir, 100, "mysqld", "")
	makeServiceProc(t, dir, 101, "nginx", "")
	makeServiceProc(t, dir, 102, "redis-server", suspiciousMaps)
	root := fsutil.NewRoot(dir)
	w := NewProcStateWatcher()
	now := time.Now()

	evs := w.ObserveWithBudget(root, "h", now, NewScanBudget(time.Second, 100), true)
	if len(evs) != 1 || evs[0].Rule != "BEH-023" {
		t.Fatalf("首轮应发现可疑 .so: %+v", evs)
	}
	if !w.ScanResult().Complete {
		t.Fatalf("首轮应完整扫描")
	}

	// 截断轮：深度预算只允许 1 个进程，不得清理其余进程基线。
	evs = w.ObserveWithBudget(root, "h", now.Add(time.Second), NewScanBudget(time.Second, 1), true)
	if w.ScanResult().Complete || !w.ScanResult().Truncated {
		t.Fatalf("预算受限应标记扫描不完整: %+v", w.ScanResult())
	}
	if w.Skipped() == 0 {
		t.Fatalf("应累计跳过次数")
	}

	// 恢复完整轮：状态未变，不应把已建立基线的 /tmp/evil.so 重新当作首次观察告警。
	evs = w.ObserveWithBudget(root, "h", now.Add(2*time.Second), NewScanBudget(time.Second, 100), true)
	if len(evs) != 0 {
		t.Fatalf("截断后基线被错误清理，导致重复告警: %+v", evs)
	}
}

func TestProcStateTwoPhaseHighPIDNotStarved(t *testing.T) {
	dir := t.TempDir()
	// 前 20 个普通进程消耗条目预算，高 PID 的 mysqld 仍应被识别并深检。
	for i := 1; i <= 20; i++ {
		makeServiceProc(t, dir, i, "bash", "")
	}
	makeServiceProc(t, dir, 9999, "mysqld", "")
	root := fsutil.NewRoot(dir)
	res := collectProcStates(root, time.Now(), NewScanBudget(time.Second, 3), 0, DefaultProcStateOptions(), nil, nil, nil)
	if res.Scanned != 1 || !res.Complete {
		t.Fatalf("两阶段扫描应识别并深检高 PID 服务进程: %+v", res)
	}
}

func TestProcStateRoundRobinCoverage(t *testing.T) {
	dir := t.TempDir()
	for i := 1; i <= 70; i++ {
		makeServiceProc(t, dir, i, "nginx", "")
	}
	root := fsutil.NewRoot(dir)
	// 本用例验证单轮 64 个进程上限与轮转，不测试单进程超时；给 Windows/并发 CI 较宽的单进程 I/O 窗口。
	opt := DefaultProcStateOptions()
	opt.PerProcMax = time.Second
	w := NewProcStateWatcherWithOptions(opt)
	now := time.Now()
	_ = w.ObserveWithBudget(root, "h", now, NewScanBudget(time.Second, 100), true)
	if w.ScanResult().Complete || w.ScanResult().Scanned != procStateMaxProcs {
		t.Fatalf("超过单轮上限应标记不完整: %+v", w.ScanResult())
	}
	firstCursor := w.cursor
	_ = w.ObserveWithBudget(root, "h", now.Add(time.Second), NewScanBudget(time.Second, 100), true)
	if w.cursor == firstCursor {
		t.Fatalf("轮转起点应前进，避免固定覆盖前 64 个服务进程")
	}
}
