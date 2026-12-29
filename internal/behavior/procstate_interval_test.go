package behavior

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

// maps 与 FD 独立周期：未到期部分不读取、不产生告警、不误判消失，也不计入不完整；
// 身份/status 轻量检查仍按主深检周期执行。
func TestProcStateIndependentMapsAndFDIntervals(t *testing.T) {
	dir := t.TempDir()
	makeProcWithFDs(t, dir, 100, "nginx", "", 2)
	root := fsutil.NewRoot(dir)
	opt := DefaultProcStateOptions()
	opt.MapsInterval = 100 * time.Second
	opt.FDInterval = 10 * time.Second
	w := NewProcStateWatcherWithOptions(opt)
	t0 := time.Now()

	// 第 1 轮：首次观察必须同时读取 maps 与 FD 建立基线。
	evs := w.ObserveWithBudget(root, "h", t0, nil, true)
	if len(evs) != 0 {
		t.Fatalf("首次观察干净进程不应告警: %+v", evs)
	}
	res := w.ScanResult()
	if res.MapsScanned != 1 || res.FDScanned != 1 || res.MapsDeferred != 0 || res.FDDeferred != 0 {
		t.Fatalf("首次观察应同时读取 maps 与 FD: %+v", res)
	}
	if !res.Complete {
		t.Fatalf("首次观察应完整: %+v", res)
	}

	// 注入可疑 .so 并修改身份：maps 未到期（100s）不得读取/告警；FD 也未到期（10s）延后；
	// 但 status 身份检查仍执行并发现 UID 变化。
	writeFile(t, dir, "proc/100/maps", "7f000000-7f001000 r-xp 00000000 00:00 0 /tmp/evil.so\n")
	writeFile(t, dir, "proc/100/status", "Name:\tnginx\nPPid:\t1\nUid:\t0\t0\t0\t0\nCapEff:\t00000000a80425fb\n")
	evs = w.ObserveWithBudget(root, "h", t0.Add(1*time.Second), nil, true)
	if len(evs) != 1 || evs[0].Rule != "BEH-025" {
		t.Fatalf("maps/FD 延后时仍应检测身份变化，且不得提前告警 maps: %+v", evs)
	}
	res = w.ScanResult()
	if res.MapsScanned != 0 || res.FDScanned != 0 || res.MapsDeferred != 1 || res.FDDeferred != 1 {
		t.Fatalf("未到周期应延后 maps/FD 读取: %+v", res)
	}
	if res.Partial || !res.Complete || !res.DeepScanComplete {
		t.Fatalf("正常延后不得标记不完整/失败: %+v", res)
	}

	// 第 3 轮（t0+10s）：仅 FD 到期，maps 仍延后；不得产生 maps 告警。
	evs = w.ObserveWithBudget(root, "h", t0.Add(10*time.Second), nil, true)
	if len(evs) != 0 {
		t.Fatalf("FD 到期而 maps 未到期时不得产生 maps 告警: %+v", evs)
	}
	res = w.ScanResult()
	if res.FDScanned != 1 || res.MapsScanned != 0 || res.MapsDeferred != 1 || res.FDDeferred != 0 {
		t.Fatalf("应只读取 FD 并延后 maps: %+v", res)
	}

	// 第 4 轮（t0+100s）：maps 到期，读取并发现新增可疑 .so（BEH-023）。
	evs = w.ObserveWithBudget(root, "h", t0.Add(100*time.Second), nil, true)
	if len(evs) != 1 || evs[0].Rule != "BEH-023" {
		t.Fatalf("maps 到期后应发现新增可疑动态库: %+v", evs)
	}
	res = w.ScanResult()
	if res.MapsScanned != 1 {
		t.Fatalf("maps 到期应读取 maps: %+v", res)
	}

	// 进程退出后完整枚举应清理基线及 maps/FD 周期记录。
	if err := os.RemoveAll(filepath.Join(dir, "proc", "100")); err != nil {
		t.Fatal(err)
	}
	_ = w.ObserveWithBudget(root, "h", t0.Add(101*time.Second), nil, true)
	res = w.ScanResult()
	if !res.SnapshotComplete {
		t.Fatalf("进程退出后的枚举应完整: %+v", res)
	}
	if len(w.prev) != 0 || len(w.lastMaps) != 0 || len(w.lastFD) != 0 {
		t.Fatalf("进程退出应清理基线及 maps/FD 周期记录: prev=%d lastMaps=%d lastFD=%d", len(w.prev), len(w.lastMaps), len(w.lastFD))
	}
}

// maps 到期而 FD 未到期：只读取 maps，FD 沿用旧基线不误报；已建立的可疑映射在延后轮次
// 不得因“未重新读取”而被当成消失或重复告警。
func TestProcStateMapsDueOnlyKeepsFDBaseline(t *testing.T) {
	dir := t.TempDir()
	makeProcWithFDs(t, dir, 200, "redis-server", "", 2)
	root := fsutil.NewRoot(dir)
	opt := DefaultProcStateOptions()
	opt.MapsInterval = 10 * time.Second
	opt.FDInterval = 100 * time.Second
	w := NewProcStateWatcherWithOptions(opt)
	t0 := time.Now()

	_ = w.ObserveWithBudget(root, "h", t0, nil, true)
	res := w.ScanResult()
	if res.MapsScanned != 1 || res.FDScanned != 1 {
		t.Fatalf("首轮应同时读取 maps/FD: %+v", res)
	}

	// 注入可疑 .so；t0+1s 两个周期都未到期。
	writeFile(t, dir, "proc/200/maps", "7f000000-7f001000 r-xp 00000000 00:00 0 /tmp/evil.so\n")
	_ = w.ObserveWithBudget(root, "h", t0.Add(1*time.Second), nil, true)
	res = w.ScanResult()
	if res.MapsScanned != 0 || res.FDScanned != 0 || res.MapsDeferred != 1 || res.FDDeferred != 1 {
		t.Fatalf("两个周期均未到期应全部延后: %+v", res)
	}

	// t0+10s：maps 到期、FD 未到期 → 只读 maps 并告警，FD 延后。
	evs := w.ObserveWithBudget(root, "h", t0.Add(10*time.Second), nil, true)
	if len(evs) != 1 || evs[0].Rule != "BEH-023" {
		t.Fatalf("maps 到期应发现可疑动态库: %+v", evs)
	}
	res = w.ScanResult()
	if res.MapsScanned != 1 || res.FDScanned != 0 || res.FDDeferred != 1 || res.MapsDeferred != 0 {
		t.Fatalf("应只读取 maps 并延后 FD: %+v", res)
	}
	key := "|200|20000"
	if old := w.prev[key]; old == nil || len(old.MappedFiles) != 1 || old.MappedFiles[0] != "/tmp/evil.so" {
		t.Fatalf("maps 基线应记录可疑映射: %+v", old)
	}

	// t0+11s：maps 与 FD 均未到期，沿用基线，不得重复告警或误判映射消失。
	evs = w.ObserveWithBudget(root, "h", t0.Add(11*time.Second), nil, true)
	if len(evs) != 0 {
		t.Fatalf("未到期轮次不得重复告警: %+v", evs)
	}
	res = w.ScanResult()
	if res.MapsDeferred != 1 || res.FDDeferred != 1 {
		t.Fatalf("t0+11s 应全部延后: %+v", res)
	}
	if old := w.prev[key]; old == nil || len(old.MappedFiles) != 1 || old.MappedFiles[0] != "/tmp/evil.so" {
		t.Fatalf("延后轮次应沿用旧 maps 基线，不得清空: %+v", old)
	}
}
