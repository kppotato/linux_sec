package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestResourceMemoryPercentAndIOStats(t *testing.T) {
	dir := t.TempDir()
	// 构造 /proc/meminfo：总内存 1GB，可用 100MB。
	if err := os.MkdirAll(filepath.Join(dir, "proc", "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile("proc/meminfo", "MemTotal: 1048576 kB\nMemAvailable: 102400 kB\nMemFree: 51200 kB\n")
	writeTestFile("proc/self/status", "Name:\tsentinel\nVmRSS:\t10240 kB\n")
	writeTestFile("proc/self/stat", "1 (sentinel) S 0 1 1 0 -1 0 0 0 0 0 100 50 0 0 20 0 1 0 0 0 0 0\n")

	limits := DefaultResourceLimits()
	limits.MaxMemoryMB = 128
	limits.MaxMemoryPercent = 2 // 1GB * 2% = 20MB，且可用内存 100MB/4 = 25MB → 有效上限 20MB
	rm := NewResourceManager(fsutil.NewRoot(dir), limits, true)
	st := rm.SampleWithProfile(time.Now(), 0, 100, 0, 0, 0, 10*time.Millisecond, 10, 0, SampleProfile{
		Coverage: &model.ProcCoverage{TotalProcesses: 100, ServiceProcesses: 10, DeepScanned: 8, Skipped: 2, Complete: false, Truncated: true},
	})
	if st.AgentMemoryLimitBytes != 21474836 {
		t.Fatalf("应取更严格的内存比例上限（1GiB 的 2%%），实际 %d", st.AgentMemoryLimitBytes)
	}
	if st.ProcCoverage == nil || st.ProcCoverage.TotalProcesses != 100 || !st.ProcCoverage.Truncated {
		t.Fatalf("应上报覆盖率统计: %+v", st.ProcCoverage)
	}
	// 第二次采样记录 CPU 用户态/系统态与 procfs IO 增量。
	fsutil.RecordRead(1234)
	fsutil.RecordReadlink()
	fsutil.RecordMapsRead(512)
	fsutil.RecordFDRead(16)
	st2 := rm.SampleWithProfile(time.Now().Add(time.Second), 0, 100, 0, 0, 0, 10*time.Millisecond, 10, 0, SampleProfile{})
	if st2.ProcfsBytesRead < 1234 || st2.ProcfsReadlinkCalls < 1 || st2.ProcMapsReads < 1 || st2.ProcFDReads < 16 {
		t.Fatalf("应上报 procfs 读取工作量: %+v", st2)
	}
	if st2.AgentUserCPUPercent < 0 || st2.AgentSystemCPUPercent < 0 {
		t.Fatalf("应包含用户态/系统态 CPU 指标: %+v", st2)
	}
}

func TestResourceThreeStateDeepProcs(t *testing.T) {
	rm := NewResourceManager(nil, DefaultResourceLimits(), true)
	if rm.DeepMaxProcs() != 64 {
		t.Fatalf("normal 模式应为 64，实际 %d", rm.DeepMaxProcs())
	}
	rm.mode = ModePressure
	if rm.DeepMaxProcs() >= 64 {
		t.Fatalf("pressure 模式应减少每轮深检进程数，实际 %d", rm.DeepMaxProcs())
	}
	rm.mode = ModeCritical
	if rm.AllowDeepScan() {
		t.Fatalf("critical 模式应暂停非必要深度检查")
	}
	// critical 模式仍保留轻量监控与高危事件采集能力（AllowDeepScan 仅控制深检）。
	if rm.ScanBudget() == nil {
		t.Fatalf("critical 模式仍应保留轻量扫描预算")
	}
}

func TestResourceMaxWorkersByMode(t *testing.T) {
	var nilRM *ResourceManager
	if nilRM.MaxWorkers() != 1 {
		t.Fatalf("nil ResourceManager 应返回 1 个 worker")
	}
	limits := DefaultResourceLimits()
	limits.MaxWorkers = 4
	rm := NewResourceManager(nil, limits, true)
	if got := rm.MaxWorkers(); got != 4 {
		t.Fatalf("normal 模式应使用配置并发 4，实际 %d", got)
	}
	rm.mode = ModePressure
	if got := rm.MaxWorkers(); got != 2 {
		t.Fatalf("pressure 模式应减半为 2，实际 %d", got)
	}
	rm.mode = ModeCritical
	if got := rm.MaxWorkers(); got != 2 {
		t.Fatalf("critical 模式减半至少保留 1（4/2=2），实际 %d", got)
	}
	limits.MaxWorkers = 1
	rm2 := NewResourceManager(nil, limits, true)
	rm2.mode = ModePressure
	if got := rm2.MaxWorkers(); got != 1 {
		t.Fatalf("pressure 模式下至少保留 1 个 worker，实际 %d", got)
	}
}
