package behavior

import (
	"fmt"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// TestProcScanPoolAttemptsCap 验证 P1：所有进入深检流程的 PID（含已退出/PID 复用）都计入 Attempted，
// 尝试次数受 MaxAttempts 约束，避免大量进程快速创建退出导致扫描风暴。
func TestProcScanPoolAttemptsCap(t *testing.T) {
	root := fsutil.NewRoot(t.TempDir()) // 空根目录：候选进程在深检前已"退出"（Gone），不计入 scanned
	var ordered []procCandidate
	for i := 0; i < 10; i++ {
		pid := 1000 + i
		ordered = append(ordered, procCandidate{
			pid: pid, comm: "nginx", start: 1, key: fmt.Sprintf("|%d|1", pid),
		})
	}
	opt := DefaultProcStateOptions()
	opt.MaxProcs = 2
	opt.MaxAttempts = 3
	opt.MaxWorkers = 1
	pool := newProcScanPool(ordered, time.Now(), NewScanBudget(time.Second, 100), opt,
		map[string]time.Time{}, map[string]time.Time{}, 1)
	pool.work(root)
	res := ProcScanResult{
		States:      map[string]*model.ProcState{},
		MapsChecked: map[string]bool{},
		FDChecked:   map[string]bool{},
		FailReasons: map[string]string{},
		FailKinds:   map[string]string{},
	}
	pool.fillResult(&res)
	if pool.attempted != 3 {
		t.Fatalf("尝试次数应受 MaxAttempts=3 约束，实际 %d", pool.attempted)
	}
	if pool.scanned != 0 {
		t.Fatalf("Gone 进程不应计入成功深检数: %d", pool.scanned)
	}
	if !res.Truncated || res.DeepScanComplete {
		t.Fatalf("达到尝试上限应标记截断/不完整: truncated=%v deepComplete=%v", res.Truncated, res.DeepScanComplete)
	}
}

// TestProcStateResultTimestamps 验证最近一次进程快照 / maps / FD 深检时间随结果上报。
func TestProcStateResultTimestamps(t *testing.T) {
	dir := t.TempDir()
	makeServiceProc(t, dir, 100, "nginx", "")
	root := fsutil.NewRoot(dir)
	w := NewProcStateWatcherWithOptions(ProcStateOptions{MaxProcs: 4})
	now := time.Now()
	_ = w.ObserveWithBudget(root, "h", now, nil, true)
	res := w.ScanResult()
	if res.LastSnapshotAt.IsZero() || res.LastMapsCheck.IsZero() || res.LastFDCheck.IsZero() {
		t.Fatalf("应记录最近快照/maps/FD 检查时间: %+v", res)
	}
	if !res.LastSnapshotComplete {
		t.Fatalf("完整枚举后 LastSnapshotComplete 应为 true: %+v", res)
	}
	// 深检暂停（critical）时保留上次时间，不清零；当前轮 SnapshotComplete=false 但最近一次快照仍完整。
	_ = w.ObserveWithBudget(root, "h", now.Add(time.Minute), nil, false)
	res = w.ScanResult()
	if res.LastSnapshotAt.IsZero() || res.LastMapsCheck.IsZero() {
		t.Fatalf("暂停深检时应保留最近一次检查时间: %+v", res)
	}
	if res.SnapshotComplete {
		t.Fatalf("暂停深检轮次 SnapshotComplete 应为 false")
	}
	if !res.LastSnapshotComplete {
		t.Fatalf("暂停深检不应改变最近一次实际快照的完整性: %+v", res)
	}
}
