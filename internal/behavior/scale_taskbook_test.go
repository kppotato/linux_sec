package behavior

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 任务书 §16：大规模进程集（10000 进程规模）下的服务进程公平轮转调度验证。
// 使用纯内存候选集模拟高 PID 服务进程，避免在测试中创建上万个真实目录/文件；
// 真实文件系统路径由 TestProcStateScale1000Processes 覆盖。
func TestScheduleCandidatesScale10000Processes(t *testing.T) {
	const totalProcs = 10000
	const serviceCount = 200
	const maxProcs = 32
	now := time.Now()
	services := make([]procCandidate, 0, serviceCount)
	// 服务进程分散在 10000 个 PID 空间的高位区间，包含数据库/缓存类与 Web 类。
	comms := []string{"mysqld", "redis-server", "nginx", "java", "postgres"}
	for i := 0; i < serviceCount; i++ {
		pid := totalProcs - serviceCount*7 + i*7
		if pid <= 1 {
			pid = 1 + i*7
		}
		services = append(services, procCandidate{
			pid:   pid,
			comm:  comms[i%len(comms)],
			start: uint64(pid * 100),
			key:   model.ProcessKey{PID: pid, StartTime: uint64(pid * 100)}.Key(),
		})
	}
	lastChecked := map[string]time.Time{}
	cursor := 0
	covered := map[string]bool{}
	rounds := 0
	for len(covered) < serviceCount && rounds < 30 {
		ordered := scheduleCandidates(services, cursor, maxProcs, lastChecked)
		checked := 0
		for _, c := range ordered {
			if checked >= maxProcs {
				break
			}
			// 模拟深检成功并记录检查时间。
			lastChecked[c.key] = now.Add(time.Duration(rounds) * time.Second)
			covered[c.key] = true
			checked++
		}
		cursor = nextCursor(cursor, checked)
		rounds++
	}
	if len(covered) != serviceCount {
		t.Fatalf("10000 进程规模下服务进程存在饥饿: covered=%d/%d rounds=%d", len(covered), serviceCount, rounds)
	}
	wantMaxRounds := (serviceCount + maxProcs - 1) / maxProcs
	if rounds > wantMaxRounds+1 {
		t.Fatalf("轮转覆盖轮数过多: rounds=%d（理论最少 %d）", rounds, wantMaxRounds)
	}
	t.Logf("10000 进程/%d 服务进程: %d 轮覆盖全部服务进程（每轮最多深检 %d）", serviceCount, rounds, maxProcs)
}

// 任务书 §16：真实文件系统规模测试（1000 进程，其中 20 个高 PID 服务进程）。
// 验证：单轮深检数受 MaxProcs 约束、轮转覆盖全部服务进程、已枚举未深检基线不被误清理。
func TestProcStateScale1000Processes(t *testing.T) {
	if testing.Short() {
		t.Skip("跳过进程规模测试（-short）")
	}
	if os.Getenv("SENTINEL_SCALE_TEST") == "" {
		t.Skip("默认跳过真实文件系统规模测试（Windows 创建大量合成文件较慢）；设置 SENTINEL_SCALE_TEST=1 运行")
	}
	total, services := 1000, 20
	dir := t.TempDir()
	procDir := filepath.Join(dir, "proc")
	if err := os.MkdirAll(procDir, 0o755); err != nil {
		t.Fatal(err)
	}
	baseFields := make([]string, 20)
	for i := range baseFields {
		baseFields[i] = "0"
	}
	baseFields[0] = "S"
	baseFields[1] = "1"
	serviceComms := []string{"nginx", "mysqld", "redis-server"}
	serviceStart := total - services
	for pid := 1; pid <= total; pid++ {
		comm := "worker"
		isSvc := pid > serviceStart
		if isSvc {
			comm = serviceComms[pid%len(serviceComms)]
		}
		p := filepath.Join(procDir, fmt.Sprint(pid))
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		f := append([]string(nil), baseFields...)
		f[19] = fmt.Sprint(pid * 100)
		stat := fmt.Sprintf("%d (%s) %s\n", pid, comm, strings.Join(f, " "))
		if err := os.WriteFile(filepath.Join(p, "stat"), []byte(stat), 0o600); err != nil {
			t.Fatal(err)
		}
		if !isSvc {
			continue
		}
		_ = os.WriteFile(filepath.Join(p, "comm"), []byte(comm+"\n"), 0o600)
		_ = os.WriteFile(filepath.Join(p, "status"), []byte(fmt.Sprintf("Name:\t%s\nPPid:\t1\nUid:\t999\t999\t999\t999\nCapEff:\t00000000a80425fb\n", comm)), 0o600)
		_ = os.WriteFile(filepath.Join(p, "maps"), []byte("7f000000-7f001000 r-xp 00000000 00:00 0 /lib/libc.so.6\n"), 0o600)
		_ = os.MkdirAll(filepath.Join(p, "fd"), 0o755)
		_ = os.MkdirAll(filepath.Join(p, "fdinfo"), 0o755)
	}

	root := fsutil.NewRoot(dir)
	opt := DefaultProcStateOptions()
	opt.MaxProcs = 8
	w := NewProcStateWatcherWithOptions(opt)
	now := time.Now()
	covered := map[string]bool{}
	var firstDur time.Duration
	rounds := 0
	for r := 0; r < 8; r++ {
		start := time.Now()
		_ = w.ObserveWithBudget(root, "h", now.Add(time.Duration(r)*time.Second), nil, true)
		d := time.Since(start)
		if r == 0 {
			firstDur = d
		}
		res := w.ScanResult()
		if !res.SnapshotComplete || res.Total != total || res.ServiceTotal != services {
			t.Fatalf("第 %d 轮快照统计错误: snapshot=%v total=%d/%d service=%d/%d res=%+v",
				r, res.SnapshotComplete, res.Total, total, res.ServiceTotal, services, res)
		}
		if res.Scanned > opt.MaxProcs {
			t.Fatalf("单轮深检数超上限: %d > %d", res.Scanned, opt.MaxProcs)
		}
		for k := range res.States {
			covered[k] = true
		}
		// 深检未覆盖全部服务进程时，已建立的基线不得因“未深检”被清理。
		if len(w.prev) < len(covered) {
			t.Fatalf("第 %d 轮基线数 %d 小于已覆盖服务进程数 %d（基线被误清理）", r, len(w.prev), len(covered))
		}
		rounds = r + 1
		if len(covered) == services {
			break
		}
	}
	if len(covered) != services {
		t.Fatalf("服务进程长期未被检查（饥饿）: covered=%d/%d rounds=%d", len(covered), services, rounds)
	}
	if len(w.prev) != services {
		t.Fatalf("全部服务进程覆盖后基线数应为 %d，实际 %d", services, len(w.prev))
	}
	t.Logf("%d 进程/%d 服务进程: 首轮耗时 %s，%d 轮覆盖全部服务进程（每轮最多深检 %d）",
		total, services, firstDur, rounds, opt.MaxProcs)
}
