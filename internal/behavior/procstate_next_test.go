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

func makeProcWithFDs(t *testing.T, dir string, pid int, comm, maps string, fdCount int) {
	t.Helper()
	p := filepath.Join(dir, "proc", fmt.Sprint(pid))
	if err := os.MkdirAll(filepath.Join(p, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p, "fdinfo"), 0o755); err != nil {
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
	for i := 0; i < fdCount; i++ {
		// Windows 下创建符号链接需要特权；此处仅验证目录遍历的限量工作量与超限标记。
		writeFile(t, dir, fmt.Sprintf("proc/%d/fd/%d", pid, i), "")
		writeFile(t, dir, fmt.Sprintf("proc/%d/fdinfo/%d", pid, i), "flags:\t0100000\n")
	}
}

func TestProcStateCompleteScanCleansExitedBaseline(t *testing.T) {
	dir := t.TempDir()
	makeServiceProc(t, dir, 100, "nginx", "7f000000-7f001000 r-xp 00000000 00:00 0 /tmp/evil.so\n")
	root := fsutil.NewRoot(dir)
	w := NewProcStateWatcher()
	now := time.Now()
	evs := w.ObserveWithBudget(root, "h", now, nil, true)
	if len(evs) != 1 || evs[0].Rule != "BEH-023" {
		t.Fatalf("首轮应发现可疑 .so: %+v", evs)
	}
	// 进程退出后完整扫描应清理基线。
	if err := os.RemoveAll(filepath.Join(dir, "proc", "100")); err != nil {
		t.Fatal(err)
	}
	_ = w.ObserveWithBudget(root, "h", now.Add(time.Second), nil, true)
	if !w.ScanResult().Complete {
		t.Fatalf("完整扫描应标记 Complete=true: %+v", w.ScanResult())
	}
	// 重新出现同 PID 同 StartTime 的进程应视为首次观察（基线已正确清理）。
	makeServiceProc(t, dir, 100, "nginx", "7f000000-7f001000 r-xp 00000000 00:00 0 /tmp/evil.so\n")
	evs = w.ObserveWithBudget(root, "h", now.Add(2*time.Second), nil, true)
	if len(evs) != 1 || evs[0].Rule != "BEH-023" {
		t.Fatalf("基线清理后重新出现应再次首次观察告警: %+v", evs)
	}
}

func TestProcStatePIDReuseDifferentStartTime(t *testing.T) {
	dir := t.TempDir()
	makeServiceProc(t, dir, 200, "nginx", "")
	root := fsutil.NewRoot(dir)
	w := NewProcStateWatcher()
	now := time.Now()
	_ = w.ObserveWithBudget(root, "h", now, nil, true)
	// 同 PID 但 StartTime 变更 → 不同进程身份，旧基线不得复用。
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[1] = "1"
	fields[19] = "999999"
	writeFile(t, dir, "proc/200/stat", fmt.Sprintf("200 (nginx) %s\n", strings.Join(fields, " ")))
	writeFile(t, dir, "proc/200/maps", "7f000000-7f001000 r-xp 00000000 00:00 0 /tmp/reused.so\n")
	evs := w.ObserveWithBudget(root, "h", now.Add(time.Second), nil, true)
	if len(evs) != 1 || evs[0].Rule != "BEH-023" {
		t.Fatalf("PID 复用应作为新进程首次观察并告警: %+v", evs)
	}
}

func TestProcStateMapsUsesBoundedRead(t *testing.T) {
	dir := t.TempDir()
	// 构造超过 MaxMapsBytes 的 maps（且含可疑 .so，若被错误当成完整快照会误报）。
	bigMaps := "7f000000-7f001000 r-xp 00000000 00:00 0 /tmp/evil.so\n" + strings.Repeat("7f001000-7f002000 r--p 00000000 00:00 0 /lib/libc.so.6\n", 100)
	makeServiceProc(t, dir, 300, "mysqld", bigMaps)
	root := fsutil.NewRoot(dir)
	opt := DefaultProcStateOptions()
	opt.MaxMapsBytes = 512
	w := NewProcStateWatcherWithOptions(opt)
	before := fsutil.SnapshotIO().BytesRead
	evs := w.ObserveWithBudget(root, "h", time.Now(), nil, true)
	readBytes := fsutil.SnapshotIO().BytesRead - before
	res := w.ScanResult()
	if !res.Partial || res.Complete {
		t.Fatalf("maps 超限应标记 Partial 且 Complete=false: %+v", res)
	}
	if len(evs) != 0 {
		t.Fatalf("不完整 maps 不得依据半份快照产生误报: %+v", evs)
	}
	// 验证真实读取量受限于 MaxMapsBytes+1（加上轻量识别/stat/status 等少量读取）。
	if readBytes > opt.MaxMapsBytes+4096 {
		t.Fatalf("maps 应限量读取，实际读取 %d 字节（上限 %d）", readBytes, opt.MaxMapsBytes)
	}
	// 记录失败原因。
	if len(res.FailReasons) == 0 {
		t.Fatalf("应记录不完整快照原因: %+v", res)
	}
}

func TestProcStateFDUsesBoundedWork(t *testing.T) {
	dir := t.TempDir()
	makeProcWithFDs(t, dir, 400, "redis-server", "", 30)
	root := fsutil.NewRoot(dir)
	opt := DefaultProcStateOptions()
	opt.MaxFDs = 5
	w := NewProcStateWatcherWithOptions(opt)
	before := fsutil.SnapshotIO().FDReads
	_ = w.ObserveWithBudget(root, "h", time.Now(), nil, true)
	fdReads := fsutil.SnapshotIO().FDReads - before
	res := w.ScanResult()
	if !res.Partial || res.Complete {
		t.Fatalf("FD 超限应标记 Partial 且 Complete=false: %+v", res)
	}
	// 1 条来自 /proc 根目录遍历，其余来自 fd 目录的 MaxFDs+1 限量读取。
	if fdReads > int64(opt.MaxFDs+2) {
		t.Fatalf("FD 目录遍历应限量，实际读取 %d 条目（允许上限 %d）", fdReads, opt.MaxFDs+2)
	}
}

func TestProcStateSchedulingPriorityAndNoStarvation(t *testing.T) {
	dir := t.TempDir()
	// 前 16 个普通 nginx，后 2 个高风险 mysqld，末位高 PID 服务进程。
	for i := 100; i < 116; i++ {
		makeServiceProc(t, dir, i, "nginx", "")
	}
	makeServiceProc(t, dir, 900, "mysqld", "")
	makeServiceProc(t, dir, 9999, "redis-server", "")
	root := fsutil.NewRoot(dir)
	w := NewProcStateWatcherWithOptions(ProcStateOptions{MaxProcs: 4})
	now := time.Now()
	// 首轮：新进程优先 + 高危插队，高危 mysqld/redis 应进入首批 4 个名额。
	_ = w.ObserveWithBudget(root, "h", now, nil, true)
	res := w.ScanResult()
	if res.Scanned != 4 || !res.Truncated || res.ServiceTotal != 18 {
		t.Fatalf("首轮应覆盖 4 个且标记截断: %+v", res)
	}
	scanned := map[int]bool{}
	for _, st := range res.States {
		scanned[st.Proc.PID] = true
	}
	if !scanned[900] || !scanned[9999] {
		t.Fatalf("高危服务进程应优先插队进入首批深检: scanned=%v", scanned)
	}
	// 后续多轮持续轮转，所有服务进程最终都应被覆盖，不发生饥饿。
	covered := map[int]bool{}
	for _, st := range res.States {
		covered[st.Proc.PID] = true
	}
	for round := 1; round < 12; round++ {
		_ = w.ObserveWithBudget(root, "h", now.Add(time.Duration(round)*time.Second), nil, true)
		for _, st := range w.ScanResult().States {
			covered[st.Proc.PID] = true
		}
	}
	if len(covered) != res.ServiceTotal {
		t.Fatalf("轮转应最终覆盖全部服务进程，实际覆盖 %d/%d", len(covered), res.ServiceTotal)
	}
}

func TestProcStateBudgetExhaustedKeepsBaselineAndReportsCoverage(t *testing.T) {
	dir := t.TempDir()
	for i := 100; i < 110; i++ {
		makeServiceProc(t, dir, i, "nginx", "")
	}
	root := fsutil.NewRoot(dir)
	w := NewProcStateWatcher()
	now := time.Now()
	_ = w.ObserveWithBudget(root, "h", now, nil, true)
	// 极紧预算：只深检少数进程，其余保留基线。
	_ = w.ObserveWithBudget(root, "h", now.Add(time.Second), NewScanBudget(time.Second, 1), true)
	res := w.ScanResult()
	if res.Complete || !res.Truncated || res.Total != 10 || res.ServiceTotal != 10 {
		t.Fatalf("预算耗尽应标记截断并统计覆盖: %+v", res)
	}
	if res.Skipped == 0 || res.MaxUnchecked <= 0 {
		t.Fatalf("应统计跳过数量与最长未检查时间: %+v", res)
	}
	// 恢复完整扫描：无新增告警（基线未被破坏）。
	evs := w.ObserveWithBudget(root, "h", now.Add(2*time.Second), nil, true)
	if len(evs) != 0 {
		t.Fatalf("截断轮不得破坏基线，恢复后不应重复告警: %+v", evs)
	}
}
