package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func writeFakeSelfProc(t *testing.T, dir string, rssKB, utime, stime int64) {
	t.Helper()
	p := filepath.Join(dir, "proc", "self")
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[11] = fmt.Sprint(utime)
	fields[12] = fmt.Sprint(stime)
	stat := fmt.Sprintf("100 (sentinel) S 1 %s\n", strings.Join(fields, " "))
	status := fmt.Sprintf("Name:\tsentinel\nVmRSS:\t%d kB\n", rssKB)
	if err := os.WriteFile(filepath.Join(p, "stat"), []byte(stat), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "status"), []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
}

func testLimits() ResourceLimits {
	l := DefaultResourceLimits()
	l.PressureRSSBytes = 1 << 20
	l.CriticalRSSBytes = 2 << 20
	l.PressureCPUPercent = 50
	l.CriticalCPUPercent = 90
	l.EnterStreak = 2
	l.RecoverStreak = 3
	return l
}

func TestResourceManagerModeHysteresis(t *testing.T) {
	dir := t.TempDir()
	writeFakeSelfProc(t, dir, 1536, 100, 50) // 1.5MB RSS，CPU 无增量
	root := fsutil.NewRoot(dir)
	rm := NewResourceManager(root, testLimits(), true)
	now := time.Now()

	sample := func() *model.PerfStatus {
		now = now.Add(10 * time.Millisecond)
		return rm.Sample(now, 0, 4096, 0, 0, 0, 20*time.Millisecond, 100, 0)
	}
	st := sample()
	if st.Mode != string(ModeNormal) || st.AgentMemoryRSSBytes != 1536*1024 {
		t.Fatalf("首次采样应为 normal 并读到 RSS: %+v", st)
	}
	st = sample()
	if st.Mode != string(ModePressure) {
		t.Fatalf("连续 2 次超压力阈值应进入 pressure: %+v", st)
	}
	if !rm.AllowDeepScan() {
		t.Fatalf("pressure 模式仍允许带预算的深检")
	}
	if rm.ScanBudget().Expired() {
		t.Fatalf("刚创建的预算不应过期")
	}

	// 进入 critical：RSS 超 2MB，连续 2 次。
	writeFakeSelfProc(t, dir, 3072, 100, 50)
	_ = sample()
	st = sample()
	if st.Mode != string(ModeCritical) || rm.AllowDeepScan() {
		t.Fatalf("连续 2 次超严重阈值应进入 critical 并暂停深检: %+v", st)
	}
	if st.DegradeReason == "" {
		t.Fatalf("降级必须给出可观察原因")
	}

	// 恢复：先回 pressure 阈值，再回正常；逐步恢复而非瞬间跳回 normal。
	writeFakeSelfProc(t, dir, 1536, 100, 50)
	for i := 0; i < 3; i++ {
		st = sample()
	}
	if st.Mode != string(ModePressure) {
		t.Fatalf("critical 恢复应逐级到 pressure: %+v", st)
	}
	writeFakeSelfProc(t, dir, 64, 100, 50)
	for i := 0; i < 3; i++ {
		st = sample()
	}
	if st.Mode != string(ModeNormal) {
		t.Fatalf("连续正常采样后应恢复到 normal: %+v", st)
	}
	// normal→pressure、pressure→critical、critical→pressure 共 3 次降级进入，1 次完全恢复。
	if dg, rec := rm.DegradedTotal(); dg != 3 || rec != 1 {
		t.Fatalf("降级/恢复计数不正确: degraded=%d recoveries=%d", dg, rec)
	}
}

func TestResourceManagerQueuePressureAndPerfJSON(t *testing.T) {
	dir := t.TempDir()
	writeFakeSelfProc(t, dir, 64, 100, 50)
	rm := NewResourceManager(fsutil.NewRoot(dir), testLimits(), true)
	now := time.Now()
	// 队列接近满载（4096 的 75%）→ pressure。
	for i := 0; i < 3; i++ {
		now = now.Add(10 * time.Millisecond)
		rm.Sample(now, 3072, 4096, 12, 0, 7, 50*time.Millisecond, 200, 3)
	}
	st := rm.Last()
	if st.Mode != string(ModePressure) || st.QueueDropped != 12 || st.AuditLost != 7 || st.DeepScanSkipped != 3 {
		t.Fatalf("队列压力与指标上报不正确: %+v", st)
	}
	data, err := json.Marshal(&model.CollectStatus{Perf: st})
	if err != nil {
		t.Fatal(err)
	}
	var decoded model.CollectStatus
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.Perf == nil || decoded.Perf.Mode != string(ModePressure) {
		t.Fatalf("PerfStatus 序列化不完整: %s err=%v", data, err)
	}
}

func TestEvaluateCollectHealth(t *testing.T) {
	base := func() model.CollectStatus {
		return model.CollectStatus{
			ProcessSource: model.SourceStatus{State: "ok"},
			FileSource:    model.SourceStatus{State: "ok"},
			NetworkSource: model.SourceStatus{State: "ok"},
			AuditSource:   model.SourceStatus{State: "ok"},
		}
	}
	cs := base()
	health, reasons := EvaluateCollectHealth(&cs, nil, false, false)
	if health != model.HealthHealthy || len(reasons) != 0 {
		t.Fatalf("健康采集应为 healthy: %s %v", health, reasons)
	}
	cs = base()
	cs.AuditSource = model.SourceStatus{State: "partial", Reason: "未知 syscall"}
	health, reasons = EvaluateCollectHealth(&cs, nil, true, true)
	if health != model.HealthPartial || len(reasons) < 3 || cs.DegradedNow() {
		t.Fatalf("局部不支持/预算截断应为 partial 且不误判核心降级: %s %v", health, reasons)
	}
	cs = base()
	perf := &model.PerfStatus{Mode: string(ModePressure), DegradeReason: "RSS 超限"}
	health, _ = EvaluateCollectHealth(&cs, perf, false, false)
	if health != model.HealthDegraded {
		t.Fatalf("压力模式应为 degraded: %s", health)
	}
	cs = base()
	perf = &model.PerfStatus{Mode: string(ModeCritical), DegradeReason: "暂停深检"}
	health, _ = EvaluateCollectHealth(&cs, perf, false, false)
	if health != model.HealthOverloaded || !cs.DegradedNow() {
		t.Fatalf("严重压力应为 overloaded 且判定采集不完整: %s", health)
	}
	cs = base()
	cs.ProcessSource = model.SourceStatus{State: "unavailable", Reason: "/proc 不可读"}
	health, _ = EvaluateCollectHealth(&cs, nil, false, false)
	if health != model.HealthUnavailable || !cs.DegradedNow() {
		t.Fatalf("核心源不可用应为 unavailable: %s", health)
	}
	if n := setAgentLowPriority(); n < 0 {
		t.Fatalf("低优先级设置返回值不应为负: %d", n)
	}
}

func TestResourceManagerDisabled(t *testing.T) {
	dir := t.TempDir()
	writeFakeSelfProc(t, dir, 99999, 100, 50)
	rm := NewResourceManager(fsutil.NewRoot(dir), testLimits(), false)
	for i := 0; i < 5; i++ {
		rm.Sample(time.Now().Add(time.Duration(i)*time.Millisecond), 0, 0, 0, 0, 0, 0, 0, 0)
	}
	if rm.Mode() != ModeNormal || !rm.AllowDeepScan() {
		t.Fatalf("关闭性能保护时应始终 normal")
	}
}
