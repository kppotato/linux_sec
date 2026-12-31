package behavior

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func eventKeys(evs []model.BehaviorEvent) []string {
	out := make([]string, 0, len(evs))
	for _, e := range evs {
		out = append(out, e.Rule+"|"+e.Target+"|"+e.Detail)
	}
	sort.Strings(out)
	return out
}

func compareScanResults(t *testing.T, label string, a, b ProcScanResult) {
	t.Helper()
	if a.Complete != b.Complete || a.SnapshotComplete != b.SnapshotComplete || a.DeepScanComplete != b.DeepScanComplete {
		t.Fatalf("%s: 完整性标记不一致 seq=%+v par=%+v", label, a, b)
	}
	if a.Truncated != b.Truncated || a.Partial != b.Partial {
		t.Fatalf("%s: Truncated/Partial 不一致 seq=%v/%v par=%v/%v", label, a.Truncated, a.Partial, b.Truncated, b.Partial)
	}
	if a.Total != b.Total || a.ServiceTotal != b.ServiceTotal || a.Scanned != b.Scanned ||
		a.Attempted != b.Attempted || a.Skipped != b.Skipped || a.TimedOut != b.TimedOut || a.Failed != b.Failed {
		t.Fatalf("%s: 计数不一致 seq=%+v par=%+v", label, a, b)
	}
	if a.MapsScanned != b.MapsScanned || a.FDScanned != b.FDScanned || a.MapsDeferred != b.MapsDeferred || a.FDDeferred != b.FDDeferred {
		t.Fatalf("%s: maps/FD 计数不一致 seq=%d/%d/%d/%d par=%d/%d/%d/%d", label,
			a.MapsScanned, a.FDScanned, a.MapsDeferred, a.FDDeferred,
			b.MapsScanned, b.FDScanned, b.MapsDeferred, b.FDDeferred)
	}
	if len(a.States) != len(b.States) {
		t.Fatalf("%s: States 数量不一致 seq=%d par=%d", label, len(a.States), len(b.States))
	}
	for k, sa := range a.States {
		sb := b.States[k]
		if sb == nil || sa.Comm != sb.Comm || len(sa.MappedFiles) != len(sb.MappedFiles) {
			t.Fatalf("%s: 进程 %s 状态不一致 seq=%+v par=%+v", label, k, sa, sb)
		}
	}
	if len(a.FailReasons) != len(b.FailReasons) {
		t.Fatalf("%s: FailReasons 数量不一致 seq=%v par=%v", label, a.FailReasons, b.FailReasons)
	}
}

func TestProcStateWorkerPoolMatchesSequential(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 30; i++ {
		comm := "nginx"
		maps := ""
		if i%7 == 0 {
			comm = "mysqld"
		}
		if i%5 == 0 {
			maps = fmt.Sprintf("7f000000-7f001000 r-xp 00000000 00:00 0 /tmp/evil%d.so\n", i)
		}
		makeServiceProc(t, dir, 100+i, comm, maps)
	}
	root := fsutil.NewRoot(dir)
	optSeq := DefaultProcStateOptions()
	optSeq.MaxWorkers = 1
	// 本测试校验并发 worker 池与串行扫描的语义/计数一致性，不校验单进程 100ms 延迟上限；
	// 在 Windows 开发机磁盘抖动时 100ms 上限会让单个进程偶发超时，放宽以避免测试误报（生产默认仍为 100ms）。
	optSeq.PerProcMax = 5 * time.Second
	optPar := DefaultProcStateOptions()
	optPar.MaxWorkers = 4
	optPar.PerProcMax = 5 * time.Second
	wSeq := NewProcStateWatcherWithOptions(optSeq)
	wPar := NewProcStateWatcherWithOptions(optPar)
	t0 := time.Now()

	evsSeq := wSeq.ObserveWithBudget(root, "h", t0, NewScanBudget(30*time.Second, 100), true)
	evsPar := wPar.ObserveWithBudget(root, "h", t0, NewScanBudget(30*time.Second, 100), true)
	if wPar.ScanResult().Workers != 4 {
		t.Fatalf("并发模式应使用 4 个 worker: %+v", wPar.ScanResult())
	}
	if wSeq.ScanResult().Workers != 1 {
		t.Fatalf("串行模式应使用 1 个 worker: %+v", wSeq.ScanResult())
	}
	compareScanResults(t, "首轮完整扫描", wSeq.ScanResult(), wPar.ScanResult())
	if got, want := strings.Join(eventKeys(evsSeq), ","), strings.Join(eventKeys(evsPar), ","); got != want {
		t.Fatalf("首轮事件不一致:\n seq=%s\n par=%s", got, want)
	}

	// 轮 2：新增可疑映射 + 身份变化 + 紧预算（只允许 5 个条目），验证并发与串行语义一致。
	writeFile(t, dir, "proc/101/maps", "7f000000-7f001000 r-xp 00000000 00:00 0 /tmp/late.so\n")
	writeFile(t, dir, "proc/102/status", "Name:\tnginx\nPPid:\t1\nUid:\t0\t0\t0\t0\nCapEff:\t00000000a80425fb\n")
	evsSeq = wSeq.ObserveWithBudget(root, "h", t0.Add(time.Second), NewScanBudget(30*time.Second, 5), true)
	evsPar = wPar.ObserveWithBudget(root, "h", t0.Add(time.Second), NewScanBudget(30*time.Second, 5), true)
	resPar := wPar.ScanResult()
	if resPar.Scanned != 5 || !resPar.Truncated || resPar.DeepScanComplete || resPar.Complete {
		t.Fatalf("紧预算应限制深检数量并标记截断: %+v", resPar)
	}
	compareScanResults(t, "紧预算轮", wSeq.ScanResult(), resPar)
	if got, want := strings.Join(eventKeys(evsSeq), ","), strings.Join(eventKeys(evsPar), ","); got != want {
		t.Fatalf("紧预算轮事件不一致:\n seq=%s\n par=%s", got, want)
	}

	// 轮 3：完整预算，验证并发轮转后基线仍然一致且不会重复告警。
	evsSeq = wSeq.ObserveWithBudget(root, "h", t0.Add(2*time.Second), NewScanBudget(30*time.Second, 100), true)
	evsPar = wPar.ObserveWithBudget(root, "h", t0.Add(2*time.Second), NewScanBudget(30*time.Second, 100), true)
	compareScanResults(t, "恢复完整轮", wSeq.ScanResult(), wPar.ScanResult())
	if got, want := strings.Join(eventKeys(evsSeq), ","), strings.Join(eventKeys(evsPar), ","); got != want {
		t.Fatalf("恢复完整轮事件不一致:\n seq=%s\n par=%s", got, want)
	}
}

func TestProcStateWorkerPoolRespectsMaxProcsAndRefillsOnFailure(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 20; i++ {
		makeServiceProc(t, dir, 100+i, "nginx", "")
	}
	root := fsutil.NewRoot(dir)
	opt := DefaultProcStateOptions()
	opt.MaxProcs = 7
	opt.MaxWorkers = 4
	w := NewProcStateWatcherWithOptions(opt)
	_ = w.ObserveWithBudget(root, "h", time.Now(), nil, true)
	res := w.ScanResult()
	if res.Scanned != 7 || res.Attempted != 7 || res.Skipped != 13 {
		t.Fatalf("并发不得突破 MaxProcs 名额: %+v", res)
	}
	if !res.Truncated || res.DeepScanComplete || res.Complete {
		t.Fatalf("达到 MaxProcs 应标记截断/深检不完整: %+v", res)
	}

	// 失败任务不占深检名额：首个候选 status 超限失败后，后续候选应补位成功。
	dir2 := t.TempDir()
	makeServiceProc(t, dir2, 100, "mysqld", "")
	writeFile(t, dir2, "proc/100/status", strings.Repeat("A", procStateStatusMaxBytes+1024))
	makeServiceProc(t, dir2, 200, "nginx", "")
	root2 := fsutil.NewRoot(dir2)
	opt2 := DefaultProcStateOptions()
	opt2.MaxProcs = 1
	opt2.MaxWorkers = 2
	w2 := NewProcStateWatcherWithOptions(opt2)
	_ = w2.ObserveWithBudget(root2, "h", time.Now(), nil, true)
	res2 := w2.ScanResult()
	if res2.Attempted != 2 || res2.Failed != 1 || res2.Scanned != 1 {
		t.Fatalf("失败任务应释放名额并补位: %+v", res2)
	}
	if !res2.Partial || res2.DeepScanComplete || res2.Complete || res2.Truncated {
		t.Fatalf("失败应标记不完整但不误报截断: %+v", res2)
	}
	if len(res2.States) != 1 {
		t.Fatalf("应仅保留成功深检的进程: %+v", res2.States)
	}
	for k := range res2.States {
		if !strings.Contains(k, "|200|") {
			t.Fatalf("补位成功的应为 pid 200: %v", res2.States)
		}
	}
}

func TestProcStateMaxWorkersClampAndSet(t *testing.T) {
	w := NewProcStateWatcherWithOptions(ProcStateOptions{MaxWorkers: 100})
	if w.opt.MaxWorkers != procStateMaxWorkers {
		t.Fatalf("MaxWorkers 应被限制在上限 %d，实际 %d", procStateMaxWorkers, w.opt.MaxWorkers)
	}
	w.SetMaxWorkers(0) // 忽略非法值
	if w.opt.MaxWorkers != procStateMaxWorkers {
		t.Fatalf("SetMaxWorkers(0) 不应修改配置: %d", w.opt.MaxWorkers)
	}
	w.SetMaxWorkers(3)
	if w.opt.MaxWorkers != 3 {
		t.Fatalf("SetMaxWorkers(3) 应生效: %d", w.opt.MaxWorkers)
	}
	w.SetMaxWorkers(100)
	if w.opt.MaxWorkers != procStateMaxWorkers {
		t.Fatalf("SetMaxWorkers 应限制上限: %d", w.opt.MaxWorkers)
	}
}
