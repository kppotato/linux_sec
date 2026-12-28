package behavior

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

func TestScanBudgetDeadlineAndItems(t *testing.T) {
	b := NewScanBudget(time.Second, 2)
	if !b.Allow() || !b.Allow() {
		t.Fatalf("前两次应允许")
	}
	if b.Allow() || !b.Truncated() || b.Items() != 2 {
		t.Fatalf("超过条目上限应拒绝并标记 truncated: items=%d truncated=%v", b.Items(), b.Truncated())
	}
	expired := NewScanBudgetWithDeadline(time.Now().Add(-time.Second), 100)
	if expired.Allow() || !expired.Expired() || !expired.Truncated() {
		t.Fatalf("已过期预算应拒绝并标记 truncated")
	}
	var nilBudget *ScanBudget
	if !nilBudget.Allow() || nilBudget.Truncated() {
		t.Fatalf("nil 预算表示不限，应始终允许")
	}
}

func TestCollectWithBudgetItemCap(t *testing.T) {
	dir := t.TempDir()
	for i := 1; i <= 8; i++ {
		addProc(t, dir, i, 0, 0, fmt.Sprintf("proc%d", i), "proc", uint64(i))
	}
	root := fsutil.NewRoot(dir)
	b := NewScanBudget(time.Second, 3)
	snap := CollectWithBudget(root, 0, b)
	if len(snap.Procs) != 3 || !b.Truncated() {
		t.Fatalf("应受条目预算限制: procs=%d truncated=%v", len(snap.Procs), b.Truncated())
	}
	// 无预算时采集全部。
	if full := Collect(root, 0); len(full.Procs) != 8 {
		t.Fatalf("无预算时应采集全部 8 个进程，实际 %d", len(full.Procs))
	}
}

func TestEnrichContainerCgroupCache(t *testing.T) {
	dir := t.TempDir()
	cg := "0::/docker/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
	for _, pid := range []int{100, 101} {
		p := filepath.Join(dir, "proc", fmt.Sprint(pid))
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "cgroup"), []byte(cg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(p, "root", "etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "root", "etc", "hostname"), []byte("app\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root := fsutil.NewRoot(dir)
	snap := &Snapshot{At: time.Now(), Procs: map[int]Proc{
		100: {PID: 100, Comm: "nginx"},
		101: {PID: 101, Comm: "nginx"},
	}}
	enrichContainerWithBudget(root, snap, nil, nil)
	if snap.Procs[100].Container == nil || snap.Procs[101].Container == nil {
		t.Fatalf("两个同 cgroup 进程均应解析容器归属")
	}
	if snap.Procs[100].Container.ID != snap.Procs[101].Container.ID || snap.Procs[100].Container.Name != "app" {
		t.Fatalf("同 cgroup 应得到相同容器引用: %+v / %+v", snap.Procs[100].Container, snap.Procs[101].Container)
	}
	// 预算耗尽时不应补充归属（不阻塞采集）。
	b := NewScanBudgetWithDeadline(time.Now().Add(-time.Second), 10)
	snap2 := &Snapshot{At: time.Now(), Procs: map[int]Proc{100: {PID: 100}}}
	enrichContainerWithBudget(root, snap2, nil, b)
	if snap2.Procs[100].Container != nil {
		t.Fatalf("预算耗尽时不应继续解析容器归属")
	}
}

func TestEngineObserveBudget(t *testing.T) {
	dir := t.TempDir()
	for i := 1; i <= 6; i++ {
		addProc(t, dir, i, 0, 0, fmt.Sprintf("p%d", i), "p", uint64(i))
	}
	root := fsutil.NewRoot(dir)
	eng := NewEngineWithHost("host-budget")
	b := NewScanBudget(time.Second, 2)
	eng.ObserveWithBudget(root, time.Now(), b)
	dur, count, truncated := eng.ScanStats()
	if count != 2 || !truncated || dur < 0 {
		t.Fatalf("预算统计不正确: dur=%v count=%d truncated=%v", dur, count, truncated)
	}
}

func TestProcStateWatcherPressureSkip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "proc", "100")
	if err := os.MkdirAll(filepath.Join(p, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "proc/100/comm", "mysqld\n")
	writeFile(t, dir, "proc/100/stat", "100 (mysqld) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 123\n")
	writeFile(t, dir, "proc/100/status", "Name:\tmysqld\nPPid:\t1\nUid:\t999\t999\t999\t999\nCapEff:\t00000000a80425fb\n")
	writeFile(t, dir, "proc/100/maps", "7f000000-7f001000 r-xp 00000000 00:00 0\n")
	root := fsutil.NewRoot(dir)
	w := NewProcStateWatcher()
	now := time.Now()

	// 首次正常深检：非 JIT 服务进程匿名可执行映射触发 BEH-024。
	evs := w.ObserveWithBudget(root, "h", now, NewScanBudget(time.Second, 10), true)
	if len(evs) != 1 || evs[0].Rule != "BEH-024" {
		t.Fatalf("首次深检应发现可疑匿名映射: %+v", evs)
	}
	// 压力下暂停深检：不产生事件，不清空基线，累计跳过次数。
	if evs := w.ObserveWithBudget(root, "h", now.Add(time.Second), nil, false); len(evs) != 0 {
		t.Fatalf("暂停深检时不应产生事件: %+v", evs)
	}
	if w.Skipped() < 1 {
		t.Fatalf("应累计跳过次数")
	}
	// 恢复深检：同一状态不应误报为新映射。
	if evs := w.ObserveWithBudget(root, "h", now.Add(2*time.Second), NewScanBudget(time.Second, 10), true); len(evs) != 0 {
		t.Fatalf("恢复深检后同一映射不应重复告警: %+v", evs)
	}
}
