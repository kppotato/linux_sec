package behavior

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/containers"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

// 合成 /proc 负载基准：仅用于对比本改动引入的预算/缓存开销，不等同于真实 Linux 生产环境数据。

func makeBenchProcRoot(b *testing.B, procs int, withCgroup bool) *fsutil.Root {
	b.Helper()
	dir := b.TempDir()
	cg := "0::/docker/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
	for i := 1; i <= procs; i++ {
		p := filepath.Join(dir, "proc", fmt.Sprint(i))
		if err := os.MkdirAll(p, 0o755); err != nil {
			b.Fatal(err)
		}
		stat := fmt.Sprintf("%d (nginx) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 %d\n", i, i)
		_ = os.WriteFile(filepath.Join(p, "stat"), []byte(stat), 0o600)
		_ = os.WriteFile(filepath.Join(p, "comm"), []byte("nginx\n"), 0o600)
		_ = os.WriteFile(filepath.Join(p, "cmdline"), []byte("nginx\x00"), 0o600)
		_ = os.WriteFile(filepath.Join(p, "status"), []byte("Name:\tnginx\nPPid:\t0\nUid:\t0\t0\t0\t0\n"), 0o600)
		if withCgroup {
			if err := os.WriteFile(filepath.Join(p, "cgroup"), []byte(cg), 0o600); err != nil {
				b.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(p, "root", "etc"), 0o755); err != nil {
				b.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p, "root", "etc", "hostname"), []byte("app\n"), 0o600); err != nil {
				b.Fatal(err)
			}
		}
	}
	return fsutil.NewRoot(dir)
}

func BenchmarkCollectNoBudget(b *testing.B) {
	root := makeBenchProcRoot(b, 500, false)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Collect(root, 0)
	}
}

func BenchmarkCollectWithBudgetConstrained(b *testing.B) {
	root := makeBenchProcRoot(b, 500, false)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// 模拟资源压力下 40ms / 最多 250 进程的预算。
		_ = CollectWithBudget(root, 0, NewScanBudget(40*time.Millisecond, 250))
	}
}

func BenchmarkEnrichContainerUncached(b *testing.B) {
	root := makeBenchProcRoot(b, 200, true)
	snap := Collect(root, 0)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for pid, p := range snap.Procs {
			p.Container = containers.ResolveContainer(root, pid)
			snap.Procs[pid] = p
		}
	}
}

func BenchmarkEnrichContainerCached(b *testing.B) {
	root := makeBenchProcRoot(b, 200, true)
	snap := Collect(root, 0)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		enrichContainerWithBudget(root, snap, nil, nil)
	}
}

func BenchmarkProcStateWatcherDeep(b *testing.B) {
	root := makeBenchProcRoot(b, 20, false)
	w := NewProcStateWatcher()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = w.ObserveWithBudget(root, "h", time.Now(), NewScanBudget(time.Second, 64), true)
	}
}

func BenchmarkProcStateWatcherPaused(b *testing.B) {
	root := makeBenchProcRoot(b, 20, false)
	w := NewProcStateWatcher()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = w.ObserveWithBudget(root, "h", time.Now(), nil, false)
	}
}

// 并发 worker 池基准：64 个服务进程单轮深检，对比串行与 4 worker 的耗时与分配。
func benchProcStateWorkers(b *testing.B, workers int) {
	root := makeBenchProcRoot(b, 64, false)
	opt := DefaultProcStateOptions()
	opt.MaxProcs = 64
	opt.MaxWorkers = workers
	w := NewProcStateWatcherWithOptions(opt)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = w.ObserveWithBudget(root, "h", time.Now(), nil, true)
	}
}

func BenchmarkProcStateWorkerPool1(b *testing.B) { benchProcStateWorkers(b, 1) }
func BenchmarkProcStateWorkerPool4(b *testing.B) { benchProcStateWorkers(b, 4) }
