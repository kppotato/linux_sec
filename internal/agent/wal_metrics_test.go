package agent

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// TestWALCapacityAndCorruptionMetrics 验证 P1-3：WAL 容量百分比/预警、写入失败、
// 读取失败与损坏文件数均显式统计，不静默删除或忽略。
func TestWALCapacityAndCorruptionMetrics(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	// 容量上限设小一些，写入 1 条较大事件即可超过 80% 预警线。
	limit := int64(1600)
	w := newEventWALWithLimit(dir, limit)
	ev := model.BehaviorEvent{
		EventID:  "wal-cap-1",
		Rule:     "BEH-004",
		Severity: model.Critical,
		Time:     time.Now(),
		Detail:   strings.Repeat("A", 1100),
	}
	if err := w.Write(ev); err != nil {
		t.Fatalf("第一条事件应能写入: %v", err)
	}
	b := w.Backlog()
	if b.MaxBytes != limit || b.Bytes <= 0 || math.Abs(b.CapacityPercent-float64(b.Bytes)*100/float64(limit)) > 0.01 {
		t.Fatalf("WAL 容量指标不正确: %+v", b)
	}
	if b.CapacityPercent < walNearFullPercent || !b.NearFull {
		t.Fatalf("容量超过 %.0f%% 应发出 NearFull 预警: %+v", walNearFullPercent, b)
	}
	if b.WriteFailed != 0 || b.Corrupted != 0 || b.ReadFailed != 0 {
		t.Fatalf("正常写入不应有失败计数: %+v", b)
	}
	// 容量不足：第二条写入失败并计入 writeFailed，不淘汰已落盘事件。
	ev2 := ev
	ev2.EventID = "wal-cap-2"
	if err := w.Write(ev2); err == nil {
		t.Fatalf("超过 WAL 容量上限应返回错误")
	}
	b = w.Backlog()
	if b.WriteFailed == 0 {
		t.Fatalf("容量不足导致的写入失败应计入 write_failed: %+v", b)
	}
	if b.Pending != 1 {
		t.Fatalf("容量不足不得淘汰已落盘高危证据: pending=%d", b.Pending)
	}

	// 写入一个损坏 WAL 文件，新实例建索引时应移入 quarantine 隔离（保留原始证据，不删除）并计入 corrupted/readFailed。
	corruptPath := filepath.Join(dir, "wal-0000000000000000001-000001-deadbeef.json")
	if err := os.WriteFile(corruptPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	w2 := newEventWALWithLimit(dir, limit)
	b2 := w2.Backlog()
	if b2.Corrupted < 1 || b2.Quarantined < 1 {
		t.Fatalf("损坏 WAL 文件应计入 corrupted/quarantined: %+v", b2)
	}
	if _, err := os.Stat(corruptPath); !os.IsNotExist(err) {
		t.Fatalf("损坏 WAL 文件应移出活跃目录: err=%v", err)
	}
	qpath := filepath.Join(dir, "quarantine", filepath.Base(corruptPath))
	if _, err := os.Stat(qpath); err != nil {
		t.Fatalf("损坏 WAL 文件应保留在 quarantine 目录供离线分析: %v", err)
	}
	if _, err := os.Stat(qpath + ".meta.json"); err != nil {
		t.Fatalf("隔离文件应带元数据记录（文件名/大小/时间/原因）: %v", err)
	}
	if b2.Pending != 1 {
		t.Fatalf("正常事件应保留在索引中: pending=%d", b2.Pending)
	}
}

// TestAuditPumpWALRetryMetric 验证 WAL 写入失败后的重试次数被统计。
func TestAuditPumpWALRetryMetric(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	statePath := filepath.Join(dir, "cursor.json")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := behavior.NewPersistentAuditTailer(logPath, statePath)
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatal(err)
	}
	p := newAuditPump(nil, "host", tailer)
	if err := os.WriteFile(filepath.Join(dir, "blocked"), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.wal = newEventWAL(filepath.Join(dir, "blocked", "wal"))
	line := "type=SYSCALL msg=audit(1700000000.100:88): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=997 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"evil\" exe=\"/tmp/evil\" key=\"sentinel_exec\"\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	p.pollOnce()
	if st := p.ReliabilityStats(); st.HighPersistFailed == 0 || len(p.retryHigh) == 0 {
		t.Fatalf("WAL 失败应进入重试队列: %+v", st)
	}
	// 下一轮重试仍失败：应累计重试次数并保持背压（返回 false）。
	if ok := p.retryPendingWAL(); ok {
		t.Fatalf("WAL 仍不可写时重试应返回 false 背压")
	}
	st := p.ReliabilityStats()
	if st.WALRetry == 0 {
		t.Fatalf("重试次数应被统计: %+v", st)
	}
}

// TestResourceHostMemoryPressure 验证 P1-4：宿主机可用内存不足时触发 pressure/critical 降级，
// 并在心跳指标与降级原因中体现。
func TestResourceHostMemoryPressure(t *testing.T) {
	dir := t.TempDir()
	writeFakeSelfProc(t, dir, 64, 100, 50)
	writeTestFileAt(t, dir, "proc/stat", "cpu  1000 0 1000 8000 0 0 0 0 0 0\n")
	// 可用内存 8% → 低于压力阈值 10%、高于严重阈值 5% → pressure。
	writeTestFileAt(t, dir, "proc/meminfo", "MemTotal: 1000000 kB\nMemAvailable: 80000 kB\n")
	limits := DefaultResourceLimits()
	limits.EnterStreak = 1
	limits.RecoverStreak = 1
	rm := NewResourceManager(fsutil.NewRoot(dir), limits, true)
	t0 := time.Now()
	st := rm.Sample(t0, 0, 100, 0, 0, 0, 10*time.Millisecond, 10, 0)
	if st.Mode != string(ModePressure) {
		t.Fatalf("宿主机可用内存 8%% 应触发 pressure: mode=%s mem=%v", st.Mode, st.HostMemAvailablePercent)
	}
	if math.Abs(st.HostMemAvailablePercent-8) > 0.01 {
		t.Fatalf("宿主机可用内存占比计算错误: %v", st.HostMemAvailablePercent)
	}
	if !strings.Contains(st.DegradeReason, "宿主机可用内存不足") {
		t.Fatalf("降级原因应包含宿主机内存不足: %s", st.DegradeReason)
	}
	// 可用内存 4% → 低于严重阈值 5% → critical。
	writeTestFileAt(t, dir, "proc/meminfo", "MemTotal: 1000000 kB\nMemAvailable: 40000 kB\n")
	st = rm.Sample(t0.Add(time.Second), 0, 100, 0, 0, 0, 10*time.Millisecond, 10, 0)
	if st.Mode != string(ModeCritical) {
		t.Fatalf("宿主机可用内存 4%% 应触发 critical: mode=%s mem=%v", st.Mode, st.HostMemAvailablePercent)
	}
}

// TestEvaluateCollectHealthWALReasons 验证 WAL 损坏/读取失败与容量预警进入健康原因。
func TestEvaluateCollectHealthWALReasons(t *testing.T) {
	cs := &model.CollectStatus{
		ProcessSource: model.SourceStatus{State: "ok"},
		FileSource:    model.SourceStatus{State: "ok"},
		NetworkSource: model.SourceStatus{State: "ok"},
		AuditSource:   model.SourceStatus{State: "ok"},
	}
	perf := &model.PerfStatus{Mode: string(ModeNormal), WALCorrupted: 1, WALNearFull: true}
	health, reasons := EvaluateCollectHealth(cs, perf, false, false)
	if health != model.HealthPartial {
		t.Fatalf("WAL 异常应降级为 partial: %s", health)
	}
	joined := strings.Join(reasons, "；")
	if !strings.Contains(joined, "WAL") {
		t.Fatalf("健康原因应包含 WAL 异常: %v", reasons)
	}
}
