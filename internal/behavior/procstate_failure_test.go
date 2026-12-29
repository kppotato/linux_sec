package behavior

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestClassifyProcErr(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{&os.PathError{Op: "open", Path: "/proc/1/status", Err: os.ErrPermission}, ProcFailPermission},
		{errors.New("解析 stat 失败"), ProcFailParse},
		{errors.New("stat 超过轻量读取上限"), ProcFailTruncated},
		{errors.New("读取 status 失败: input/output error"), ProcFailRead},
	}
	for _, c := range cases {
		if got := classifyProcErr(c.err); got != c.want {
			t.Fatalf("classifyProcErr(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

// TestProcStateReadFailureKeepsBaselineAndStreak 验证 P1-6：
// 读取失败不得覆盖旧基线或产生空状态事件；失败原因、分类与连续失败轮数被显式记录；恢复成功后清零。
func TestProcStateReadFailureKeepsBaselineAndStreak(t *testing.T) {
	dir := t.TempDir()
	addProc(t, dir, 300, 1, 0, "nginx", "nginx: master process", 10000)
	statusPath := filepath.Join(dir, "proc", "300", "status")
	writeFile(t, dir, "proc/300/status", "Name:\tnginx\nPPid:\t1\nUid:\t0\t0\t0\t0\nCapEff:\t00000000\n")
	writeFile(t, dir, "proc/300/maps", "")

	root := fsutil.NewRoot(dir)
	w := NewProcStateWatcher()
	t0 := time.Now()
	baseEvs := w.Observe(root, "h", t0)
	if len(w.prev) != 1 {
		t.Fatalf("首次扫描应建立 1 条基线: %d", len(w.prev))
	}
	var key string
	var baseline *model.ProcState
	for k, st := range w.prev {
		key, baseline = k, st
	}
	_ = baseEvs

	// 模拟 status 读取失败（目录不可作为文件读取；Windows 可能归类为 permission，Linux 为 read）。
	if err := os.Remove(statusPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(statusPath, 0o755); err != nil {
		t.Fatal(err)
	}
	evs := w.Observe(root, "h", t0.Add(time.Second))
	if len(evs) != 0 {
		t.Fatalf("读取失败不应产生空状态或误报事件: %+v", evs)
	}
	got := w.prev[key]
	if got == nil || got.UID != baseline.UID || got.Exe != baseline.Exe {
		t.Fatalf("读取失败必须保留旧基线，不得覆盖为空状态: before=%+v after=%+v", baseline, got)
	}
	kinds := w.FailKinds()
	if kinds[key] != ProcFailPermission && kinds[key] != ProcFailRead {
		t.Fatalf("读取失败分类应区分权限不足/读取失败: %+v", kinds)
	}
	if w.FailReasons()[key] == "" {
		t.Fatalf("应记录失败原因")
	}
	if w.FailStreaks()[key] != 1 {
		t.Fatalf("连续失败轮数应为 1: %+v", w.FailStreaks())
	}
	if w.ScanResult().DeepScanComplete || !w.ScanResult().Partial {
		t.Fatalf("读取失败应标记本轮深检不完整: %+v", w.ScanResult())
	}

	// 连续第二次失败：连续失败轮数累加至 2。
	w.Observe(root, "h", t0.Add(2*time.Second))
	if w.FailStreaks()[key] != 2 {
		t.Fatalf("连续失败轮数应为 2: %+v", w.FailStreaks())
	}

	// 恢复读取：连续失败计数清零，不因“恢复”误报基线变化。
	if err := os.Remove(statusPath); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "proc/300/status", "Name:\tnginx\nPPid:\t1\nUid:\t0\t0\t0\t0\nCapEff:\t00000000\n")
	evs = w.Observe(root, "h", t0.Add(3*time.Second))
	if len(evs) != 0 {
		t.Fatalf("读取恢复后不应误报事件: %+v", evs)
	}
	if w.FailStreaks()[key] != 0 {
		t.Fatalf("恢复成功后连续失败轮数应清零: %+v", w.FailStreaks())
	}
	if _, ok := w.FailKinds()[key]; ok {
		t.Fatalf("恢复成功后应清除失败分类: %+v", w.FailKinds())
	}
}
