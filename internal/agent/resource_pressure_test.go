package agent

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/config"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

func writeTestFileAt(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBuildProcStateOptionsWiresMaxProcScan(t *testing.T) {
	cfg := config.Default()
	cfg.Performance.MaxProcScan = 1234
	cfg.Performance.MaxProcStateProcs = 7
	cfg.Performance.MaxProcMapsBytes = 4096
	cfg.Performance.MaxProcFDs = 32
	cfg.Performance.MaxWorkers = 3
	opt := Options{MapsInterval: time.Minute, FDInterval: 2 * time.Minute}
	limits := DefaultResourceLimits()
	limits.MaxWorkers = 3
	po := buildProcStateOptions(cfg, opt, limits)
	if po.LightMaxProcs != 1234 {
		t.Fatalf("max_proc_scan 必须映射到轻量枚举上限 LightMaxProcs，实际 %d", po.LightMaxProcs)
	}
	if po.MaxProcs != 7 || po.MaxMapsBytes != 4096 || po.MaxFDs != 32 || po.MaxWorkers != 3 {
		t.Fatalf("其余深检参数映射不正确: %+v", po)
	}
	if po.MapsInterval != time.Minute || po.FDInterval != 2*time.Minute {
		t.Fatalf("maps/FD 独立周期映射不正确: %+v", po)
	}
}

func TestEffectivePartIntervalsByMode(t *testing.T) {
	base := 10 * time.Second
	opt := Options{MapsInterval: 30 * time.Second, FDInterval: 0}
	m, f := effectivePartIntervals(opt, ModeNormal, base)
	if m != 30*time.Second || f != 0 {
		t.Fatalf("normal 应保持配置值: maps=%s fd=%s", m, f)
	}
	m, f = effectivePartIntervals(opt, ModePressure, base)
	if m != 60*time.Second || f != 20*time.Second {
		t.Fatalf("pressure 应降低 maps/FD 频率（周期翻倍）: maps=%s fd=%s", m, f)
	}
	m, f = effectivePartIntervals(opt, ModeCritical, base)
	if m != 120*time.Second || f != 40*time.Second {
		t.Fatalf("critical 应进一步降低频率: maps=%s fd=%s", m, f)
	}
}

func TestResourceHostPressureMetrics(t *testing.T) {
	dir := t.TempDir()
	writeFakeSelfProc(t, dir, 64, 100, 50)
	writeTestFileAt(t, dir, "proc/stat", "cpu  1000 0 1000 8000 0 0 0 0 0 0\n")
	writeTestFileAt(t, dir, "proc/pressure/cpu", "some avg10=35.00 avg60=10.00 avg300=5.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	writeTestFileAt(t, dir, "proc/pressure/io", "some avg10=5.00 avg60=1.00 avg300=0.50 total=1\n")
	writeTestFileAt(t, dir, "sys/fs/cgroup/cpu.stat", "nr_periods 100\nnr_throttled 10\nthrottled_usec 1000\n")
	limits := DefaultResourceLimits()
	limits.EnterStreak = 1
	limits.RecoverStreak = 1
	rm := NewResourceManager(fsutil.NewRoot(dir), limits, true)
	t0 := time.Now()
	rm.Sample(t0, 0, 100, 0, 0, 0, 10*time.Millisecond, 10, 0)

	// 1s 内总 jiffies +10000：user +9000、idle +500、iowait +500 → CPU 90%，iowait 5%；cgroup 限流 0.5s → 50%。
	writeTestFileAt(t, dir, "proc/stat", "cpu  10000 0 1000 8500 500 0 0 0 0 0\n")
	writeTestFileAt(t, dir, "sys/fs/cgroup/cpu.stat", "nr_periods 100\nnr_throttled 10\nthrottled_usec 501000\n")
	st := rm.Sample(t0.Add(time.Second), 0, 100, 0, 0, 0, 10*time.Millisecond, 10, 0)
	if math.Abs(st.HostCPUPercent-90) > 0.01 || math.Abs(st.HostIOWaitPercent-5) > 0.01 {
		t.Fatalf("宿主机 CPU/iowait 计算不正确: cpu=%v iowait=%v", st.HostCPUPercent, st.HostIOWaitPercent)
	}
	if st.HostPressureCPUAvg10 != 35 || st.HostPressureIOAvg10 != 5 {
		t.Fatalf("PSI 指标读取不正确: cpu=%v io=%v", st.HostPressureCPUAvg10, st.HostPressureIOAvg10)
	}
	if math.Abs(st.CgroupCPUThrottledPercent-50) > 0.01 {
		t.Fatalf("cgroup CPU 限流比例计算不正确: %v", st.CgroupCPUThrottledPercent)
	}
	if st.Mode != string(ModePressure) {
		t.Fatalf("宿主机压力升高应触发 pressure 模式: %+v", st)
	}
	if !strings.Contains(st.DegradeReason, "宿主机 CPU") {
		t.Fatalf("降级原因应包含宿主机压力: %s", st.DegradeReason)
	}
}

func TestResourceMonitorOverheadRatio(t *testing.T) {
	dir := t.TempDir()
	writeFakeSelfProc(t, dir, 64, 100, 50)
	writeSelfStat := func(utime, stime int) {
		fields := make([]string, 20)
		for i := range fields {
			fields[i] = "0"
		}
		fields[0] = "S"
		fields[1] = "1"
		fields[11] = itoa64(int64(utime))
		fields[12] = itoa64(int64(stime))
		writeTestFileAt(t, dir, "proc/self/stat", "100 (sentinel) "+strings.Join(fields, " ")+"\n")
	}
	writeSelfStat(100, 50)
	limits := DefaultResourceLimits()
	limits.EnterStreak = 100
	rm := NewResourceManager(fsutil.NewRoot(dir), limits, true)
	t0 := time.Now()
	rm.Sample(t0, 0, 100, 0, 0, 0, 10*time.Millisecond, 10, 0)
	writeSelfStat(200, 50) // 1s 内 CPU 时间 +100 ticks = 单核 100%
	st := rm.Sample(t0.Add(time.Second), 0, 100, 0, 0, 0, 10*time.Millisecond, 10, 0)
	want := st.AgentCPUPercent / (100 * float64(runtime.NumCPU()))
	if st.AgentCPUPercent < 90 || math.Abs(st.MonitorOverheadRatio-want) > 1e-9 || st.MonitorOverheadRatio <= 0 {
		t.Fatalf("monitor_overhead_ratio 计算不正确: agentCPU=%v ratio=%v want=%v", st.AgentCPUPercent, st.MonitorOverheadRatio, want)
	}
}

func TestResourceEffectiveRSSLimitsSemantics(t *testing.T) {
	dir := t.TempDir()
	writeTestFileAt(t, dir, "proc/meminfo", "MemTotal: 4194304 kB\nMemAvailable: 2097152 kB\n")
	limits := DefaultResourceLimits()
	limits.PressureRSSBytes = 120 << 20
	limits.CriticalRSSBytes = 200 << 20
	limits.MaxMemoryMB = 128
	limits.MaxMemoryPercent = 0
	rm := NewResourceManager(fsutil.NewRoot(dir), limits, true)
	p, c, max := rm.EffectiveRSSLimits()
	if max != 128<<20 || c != 128<<20 || p != 120<<20 {
		t.Fatalf("max_memory_mb 硬上限应生效且保留配置的压力阈值: pressure=%d critical=%d max=%d", p, c, max)
	}

	// 硬上限低于 pressure 配置时：critical=硬上限，pressure 退到 critical-1MB，保证逐级降级。
	limits.MaxMemoryMB = 64
	rm2 := NewResourceManager(fsutil.NewRoot(dir), limits, true)
	p, c, max = rm2.EffectiveRSSLimits()
	if max != 64<<20 || c != 64<<20 || p != 63<<20 {
		t.Fatalf("硬上限低于压力阈值时语义不正确: pressure=%d critical=%d max=%d", p, c, max)
	}

	// max_memory_percent 更严格时取比例上限。
	writeTestFileAt(t, dir, "proc/meminfo", "MemTotal: 1048576 kB\nMemAvailable: 102400 kB\n")
	limits.MaxMemoryMB = 128
	limits.MaxMemoryPercent = 2
	rm3 := NewResourceManager(fsutil.NewRoot(dir), limits, true)
	p, c, max = rm3.EffectiveRSSLimits()
	if max != 21474836 || c != 21474836 || p != 21474836-(1<<20) {
		t.Fatalf("max_memory_percent 硬上限语义不正确: pressure=%d critical=%d max=%d", p, c, max)
	}
}
