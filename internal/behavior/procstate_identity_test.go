package behavior

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// TestReadProcIdentityBriefRejectsUnparsableStat 验证 stat 解析失败时不得回退为 StartTime=0 的有效身份。
func TestReadProcIdentityBriefRejectsUnparsableStat(t *testing.T) {
	dir := t.TempDir()
	makeServiceProc(t, dir, 100, "nginx", "")
	// 破坏 stat，但保留 comm：旧实现会退回 comm 并返回 StartTime=0。
	if err := os.WriteFile(filepath.Join(dir, "proc", "100", "stat"), []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := fsutil.NewRoot(dir)
	comm, start, ok, err := readProcIdentityBrief(root, 100, DefaultProcStateOptions())
	if ok || err == nil || comm != "" || start != 0 {
		t.Fatalf("stat 无法解析时不得返回有效身份: comm=%q start=%d ok=%v err=%v", comm, start, ok, err)
	}
	res := collectProcStates(root, time.Now(), NewScanBudget(time.Second, 100), 0, DefaultProcStateOptions(), nil, nil, nil)
	if res.SnapshotComplete || res.Failed == 0 || !res.Partial {
		t.Fatalf("无法确认身份的进程应标记枚举不完整: %+v", res)
	}
}

// TestCollectProcStatePIDReuseGone 验证深检前 StartTime 变化（PID 被复用）时跳过状态更新。
func TestCollectProcStatePIDReuseGone(t *testing.T) {
	dir := t.TempDir()
	makeServiceProc(t, dir, 100, "mysqld", "")
	// 覆盖 stat 的 StartTime：模拟 pid 100 被新进程复用。
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[1] = "1"
	fields[19] = "20000"
	writeFile(t, dir, "proc/100/stat", "100 (nginx) "+joinFields(fields)+"\n")
	root := fsutil.NewRoot(dir)
	cr := collectProcState(root, 100, "mysqld", 10000, time.Now(), NewScanBudget(time.Second, 100), DefaultProcStateOptions(), true, true)
	if !cr.Gone || cr.OK || cr.State != nil {
		t.Fatalf("PID 复用（StartTime 变化）应返回 Gone 且不产出状态: %+v", cr)
	}
}

// TestCollectProcStateStatusMissingGone 验证读取 status 时进程已退出不会生成 UID/EUID=0 的空状态。
func TestCollectProcStateStatusMissingGone(t *testing.T) {
	dir := t.TempDir()
	makeServiceProc(t, dir, 100, "mysqld", "")
	if err := os.Remove(filepath.Join(dir, "proc", "100", "status")); err != nil {
		t.Fatal(err)
	}
	root := fsutil.NewRoot(dir)
	cr := collectProcState(root, 100, "mysqld", 10000, time.Now(), NewScanBudget(time.Second, 100), DefaultProcStateOptions(), true, true)
	if !cr.Gone || cr.OK || cr.State != nil {
		t.Fatalf("status 不存在应判定进程已退出，不得产出空状态: %+v", cr)
	}
}

// TestProcStateWatcherPIDReuseNoFalseIdentityChange 验证 PID 复用不会把新进程数据覆盖到旧进程基线下。
func TestProcStateWatcherPIDReuseNoFalseIdentityChange(t *testing.T) {
	dir := t.TempDir()
	makeServiceProc(t, dir, 100, "mysqld", "7f000000-7f001000 r-xp 00000000 00:00 0 /usr/lib/libc.so.6\n")
	root := fsutil.NewRoot(dir)
	w := NewProcStateWatcher()
	now := time.Now()
	_ = w.ObserveWithBudget(root, "h", now, NewScanBudget(time.Second, 100), true)
	oldKey := model.ProcessKey{PID: 100, StartTime: 10000}.Key()
	if _, ok := w.prev[oldKey]; !ok {
		t.Fatalf("首轮应建立旧进程基线: %+v", w.prev)
	}

	// PID 100 被新进程（不同 StartTime/comm/uid）复用。
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[1] = "1"
	fields[19] = "20000"
	writeFile(t, dir, "proc/100/stat", "100 (nginx) "+joinFields(fields)+"\n")
	writeFile(t, dir, "proc/100/comm", "nginx\n")
	writeFile(t, dir, "proc/100/status", "Name:/tnginx/nPPid:/t1/nUid:/t0/t0/t0/t0/nCapEff:/t0000003fffffffff/n")
	writeFile(t, dir, "proc/100/maps", "7f000000-7f001000 r-xp 00000000 00:00 0 /usr/lib/libc.so.6\n")
	evs := w.ObserveWithBudget(root, "h", now.Add(time.Second), NewScanBudget(time.Second, 100), true)
	newKey := model.ProcessKey{PID: 100, StartTime: 20000}.Key()
	if _, ok := w.prev[newKey]; !ok {
		t.Fatalf("应建立新进程基线: %+v", w.prev)
	}
	if _, ok := w.prev[oldKey]; ok {
		t.Fatalf("旧进程基线应被清理，不得被新进程数据覆盖: %+v", w.prev)
	}
	for _, ev := range evs {
		if ev.Rule == "BEH-025" {
			t.Fatalf("PID 复用不应产生旧进程身份变化告警: %+v", ev)
		}
	}
}

// TestProcStateLightMaxProcsLimitsEnumeration 验证 max_proc_scan 对应的 LightMaxProcs 真正限制轻量枚举数量。
func TestProcStateLightMaxProcsLimitsEnumeration(t *testing.T) {
	dir := t.TempDir()
	for i := 1; i <= 5; i++ {
		makeServiceProc(t, dir, i, "nginx", "")
	}
	root := fsutil.NewRoot(dir)
	opt := DefaultProcStateOptions()
	opt.LightMaxProcs = 2
	res := collectProcStates(root, time.Now(), NewScanBudget(time.Second, 100), 0, opt, nil, nil, nil)
	if res.Total != 2 || !res.Truncated || res.SnapshotComplete {
		t.Fatalf("LightMaxProcs=2 应限制轻量枚举并标记不完整: total=%d truncated=%v snapshot=%v", res.Total, res.Truncated, res.SnapshotComplete)
	}
	if res.ServiceTotal > 2 || res.Scanned > 2 {
		t.Fatalf("枚举与深检均不得超过上限: services=%d scanned=%d", res.ServiceTotal, res.Scanned)
	}
}

func joinFields(fields []string) string {
	out := ""
	for i, f := range fields {
		if i > 0 {
			out += " "
		}
		out += f
	}
	return out
}
