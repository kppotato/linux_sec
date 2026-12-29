package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestAuditPumpPriorityQueue(t *testing.T) {
	dir := t.TempDir()
	p := &auditPump{maxHigh: 3, maxLow: 3, wal: newEventWAL(filepath.Join(dir, "wal"))}
	low := func(i int) model.BehaviorEvent {
		return model.BehaviorEvent{Rule: "BEH-low", Severity: model.Medium, Time: time.Now(), Detail: string(rune('a' + i))}
	}
	high := func(i int) model.BehaviorEvent {
		return model.BehaviorEvent{
			EventID:  string(rune('A' + i)),
			Rule:     "BEH-high",
			Severity: model.Critical,
			Time:     time.Now(),
			Detail:   string(rune('A' + i)),
		}
	}
	p.enqueueLocked([]model.BehaviorEvent{low(0), low(1), low(2), high(0), high(1), high(2), low(3)})
	length, capacity, dropped, _ := p.QueueStats()
	if capacity != 6 || length != 6 || dropped != 1 {
		t.Fatalf("有界队列统计不正确: len=%d cap=%d dropped=%d", length, capacity, dropped)
	}
	drained := p.Drain()
	if len(drained) != 6 {
		t.Fatalf("应保留 6 条事件，实际 %d", len(drained))
	}
	for i := 0; i < 3; i++ {
		if drained[i].Severity != model.Critical {
			t.Fatalf("高优先级事件应排在前面且不被低优先级挤出: %+v", drained[i])
		}
	}
	// 已 Drain 交给上报层的事件在 ACK 前仍处于在途状态，先模拟服务端 ACK 再复用相同 EventID。
	p.AckReported([]string{"A", "B", "C"})
	// 高危队列满时不得静默淘汰高危事件：enqueueLocked 不写入 WAL，仅用于内存恢复入队；
	// WAL 可靠性由 processEventsLocked 保证，这里校验内存队列本身不会删除已有高危事件。
	for i := 0; i < 4; i++ {
		if err := p.wal.Write(high(i)); err != nil {
			t.Fatal(err)
		}
	}
	p.enqueueLocked([]model.BehaviorEvent{high(0), high(1), high(2), high(3)})
	_, _, dropped, _ = p.QueueStats()
	if dropped != 1 || len(p.highQueue) != 3 {
		t.Fatalf("高危队列有界且不淘汰已有高危事件: dropped=%d len=%d", dropped, len(p.highQueue))
	}
	pending, _, _, _, _ := p.wal.Stats()
	if pending != 4 {
		t.Fatalf("WAL 应保留全部 4 条高危事件，实际 %d", pending)
	}
}

func TestAuditPumpBackpressureDoesNotCommitCursor(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	statePath := filepath.Join(dir, "audit-cursor.json")
	line := "type=SYSCALL msg=audit(1700000000.100:42): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=999 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"sh\" exe=\"/bin/sh\" key=\"sentinel_exec\"\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := behavior.NewPersistentAuditTailer(logPath, statePath)
	p := newAuditPump(nil, "host", tailer)
	p.wal = newEventWAL(filepath.Join(dir, "wal"))
	// 普通队列已达 90% 阈值 → 暂停消费且不推进游标。
	p.maxHigh = 1
	p.maxLow = 1
	p.enqueueLocked([]model.BehaviorEvent{{Rule: "BEH-low", Severity: model.Medium}})
	p.pollOnce()
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("背压时不应提交游标，避免重启后漏采")
	}
	p.Drain()
	p.pollOnce()
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("恢复消费后应提交游标: %v", err)
	}
}

// TestAuditPumpHighRiskWALBeforeCursor 验证：高危事件持久化失败时游标只提交到安全前缀，
// 成功持久化后按事件偏移推进游标，且普通事件拥堵不影响高危持久化。
func TestAuditPumpHighRiskWALBeforeCursor(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	statePath := filepath.Join(dir, "cursor.json")
	line := "type=SYSCALL msg=audit(1700000000.100:42): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=999 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"sh\" exe=\"/bin/sh\" key=\"sentinel_exec\"\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := behavior.NewPersistentAuditTailer(logPath, statePath)
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatal(err)
	}
	p := newAuditPump(nil, "host", tailer)
	// WAL 目录是无法创建文件的位置 → 持久化必失败。
	if err := os.WriteFile(filepath.Join(dir, "blocked"), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.wal = newEventWAL(filepath.Join(dir, "blocked", "wal"))
	high := model.BehaviorEvent{EventID: "evt-high-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	low := model.BehaviorEvent{EventID: "evt-low-1", Rule: "BEH-low", Severity: model.Medium, Time: time.Now()}
	// 高危事件起始偏移为 100（低危事件结束处）；WAL 失败时游标只能提交到 100，不能提交到其结束偏移 200。
	starts := map[string]int64{
		"evt-low-1":  0,
		"evt-high-1": 100,
	}
	safe := p.processEventsLocked([]model.BehaviorEvent{low, high}, starts)
	if safe != 100 {
		t.Fatalf("高危持久化失败时游标只能提交到失败事件起始偏移 100，实际 %d", safe)
	}
	st := p.ReliabilityStats()
	if st.HighPersistFailed != 1 || st.LowLost != 0 {
		t.Fatalf("可靠性统计不正确: %+v", st)
	}
	if len(p.retryHigh) != 1 {
		t.Fatalf("失败的高危事件应进入有界重试队列: %d", len(p.retryHigh))
	}
	if p.retryPendingWAL() {
		t.Fatalf("WAL 仍不可写时重试应返回 false（保持背压、不推进游标）")
	}
	if p.lastErr == "" {
		t.Fatalf("WAL 持久化失败应记录 lastErr 供健康降级上报")
	}
	// 修复 WAL 路径后重试成功：事件进入队列并可从 WAL 确认。
	p.wal = newEventWAL(filepath.Join(dir, "wal"))
	if !p.retryPendingWAL() {
		t.Fatalf("WAL 恢复后重试应成功")
	}
	if len(p.retryHigh) != 0 {
		t.Fatalf("重试成功后应清空重试队列: %d", len(p.retryHigh))
	}
	if len(p.highQueue) != 1 || p.highQueue[0].EventID != "evt-high-1" {
		t.Fatalf("重试成功后高危事件应进入上报队列: %+v", p.highQueue)
	}
	// 修复 WAL 路径后重新处理同一批事件：应成功持久化并推进到完整读取偏移。
	p.highQueue = nil
	safe = p.processEventsLocked([]model.BehaviorEvent{low, high}, starts)
	if safe != tailer.ReadOffset() {
		t.Fatalf("持久化成功应提交完整读取偏移，safe=%d read=%d", safe, tailer.ReadOffset())
	}
	pending, _, _, _, _ := p.wal.Stats()
	if pending != 1 {
		t.Fatalf("高危事件应可靠写入 WAL，实际 %d", pending)
	}
	p.AckReported([]string{"evt-high-1"})
	pending, _, _, acked, _ := p.wal.Stats()
	if pending != 0 || acked != 1 {
		t.Fatalf("服务端 ACK 后应清理 WAL: pending=%d acked=%d", pending, acked)
	}
}

func TestAuditPumpWALRetryNoDuplicateEnqueue(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := behavior.NewPersistentAuditTailer(logPath, filepath.Join(dir, "cursor.json"))
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatal(err)
	}
	p := newAuditPump(nil, "host", tailer)
	if err := os.WriteFile(filepath.Join(dir, "blocked"), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.wal = newEventWAL(filepath.Join(dir, "blocked", "wal"))
	ev := model.BehaviorEvent{EventID: "evt-dup-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	starts := map[string]int64{"evt-dup-1": 0}
	_ = p.processEventsLocked([]model.BehaviorEvent{ev}, starts)
	if len(p.retryHigh) != 1 {
		t.Fatalf("WAL 失败事件应进入重试队列: %d", len(p.retryHigh))
	}
	p.wal = newEventWAL(filepath.Join(dir, "wal"))
	if !p.retryPendingWAL() {
		t.Fatalf("WAL 恢复后重试应成功")
	}
	if len(p.highQueue) != 1 {
		t.Fatalf("重试成功后应入队 1 条: %d", len(p.highQueue))
	}
	// 模拟下一轮从安全前缀重读同一事件：不得重复入队/重复上报。
	_ = p.processEventsLocked([]model.BehaviorEvent{ev}, starts)
	if len(p.highQueue) != 1 {
		t.Fatalf("重试成功后再从日志重读不应重复入队: %d", len(p.highQueue))
	}
	p.AckReported([]string{"evt-dup-1"})
	if len(p.highQueued) != 0 {
		t.Fatalf("服务端 ACK 后应清理去重记录: %v", p.highQueued)
	}
}
