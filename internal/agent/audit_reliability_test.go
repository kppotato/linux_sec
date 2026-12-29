package agent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// TestAuditPumpCrashRecoveryKeepsFailedHighEvent 模拟 WAL 写入失败 → 进程退出 → 重启，
// 确认游标停在失败事件起始偏移（未越过事件内容），重启后该事件仍能从 audit 日志重新采集。
func TestAuditPumpCrashRecoveryKeepsFailedHighEvent(t *testing.T) {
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

	line := "type=SYSCALL msg=audit(1700000000.100:77): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=999 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"evil\" exe=\"/tmp/evil\" key=\"sentinel_exec\"\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	p.pollOnce()
	if got := tailer.CommittedOffset(); got != 0 {
		t.Fatalf("WAL 持久化失败时游标必须停在失败事件起始偏移 0，不能越过事件，实际 %d", got)
	}
	if st := p.ReliabilityStats(); st.HighPersistFailed == 0 {
		t.Fatalf("应记录高危持久化失败: %+v", st)
	}
	if evs := p.Drain(); len(evs) != 0 {
		t.Fatalf("WAL 失败时事件尚未可靠持久化，不应进入上报队列: %+v", evs)
	}

	// 模拟进程重启：新 tailer 从持久化游标续读，新 pump 使用可写 WAL。
	tailer2 := behavior.NewPersistentAuditTailer(logPath, statePath)
	p2 := newAuditPump(nil, "host", tailer2)
	p2.wal = newEventWAL(filepath.Join(dir, "wal"))
	p2.pollOnce()
	evs := p2.Drain()
	found := false
	for _, ev := range evs {
		if ev.Rule == "BEH-004" && ev.Severity == model.High {
			found = true
		}
	}
	if !found {
		t.Fatalf("重启后应从游标重新采集失败事件（/tmp/evil 执行），实际事件: %+v", evs)
	}
	if tailer2.CommittedOffset() == 0 {
		t.Fatalf("重启后成功持久化应推进游标")
	}
	pending, _, _, _, _ := p2.wal.Stats()
	if pending != 1 {
		t.Fatalf("重启后高危事件应写入 WAL，实际 pending=%d", pending)
	}
}

// TestAuditPumpCriticalModeStillPersistsHigh 资源 critical 模式仍必须保留高危事件采集与 WAL 持久化。
func TestAuditPumpCriticalModeStillPersistsHigh(t *testing.T) {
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
	line := "type=SYSCALL msg=audit(1700000000.200:78): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=998 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"evil\" exe=\"/tmp/evil\" key=\"sentinel_exec\"\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	rm := NewResourceManager(nil, DefaultResourceLimits(), true)
	rm.mode = ModeCritical
	p := newAuditPump(nil, "host", tailer)
	p.rm = rm
	p.wal = newEventWAL(filepath.Join(dir, "wal"))
	p.pollOnce()
	pending, _, _, _, _ := p.wal.Stats()
	if pending == 0 {
		t.Fatalf("critical 模式不得停止高危事件 WAL 持久化")
	}
	if evs := p.Drain(); len(evs) == 0 {
		t.Fatalf("critical 模式仍应产出高危事件供上报")
	}
}

// TestAuditPumpWALDrainRefillsAllEvents 验证 WAL 作为权威待发送队列：
// 写入超过内存队列容量的事件后，连续 Drain 应最终取出每一条，不因队列满而永久滞留。
func TestAuditPumpWALDrainRefillsAllEvents(t *testing.T) {
	dir := t.TempDir()
	w := newEventWAL(filepath.Join(dir, "wal"))
	total := 7
	for i := 0; i < total; i++ {
		ev := model.BehaviorEvent{
			EventID:  "wal-fill-" + itoa64(int64(i)),
			Rule:     "BEH-001",
			Severity: model.Critical,
			Time:     time.Now().Add(time.Duration(i) * time.Millisecond),
			Detail:   "fill",
		}
		if err := w.Write(ev); err != nil {
			t.Fatal(err)
		}
	}
	p := &auditPump{wal: w, maxHigh: 2, maxLow: 4, highQueued: map[string]struct{}{}}
	if n := p.Replay(); n != 2 {
		t.Fatalf("Replay 应分页只加载 maxHigh=2 条，实际 %d", n)
	}
	got := map[string]bool{}
	for round := 0; round < 10; round++ {
		batch := p.Drain()
		if len(batch) == 0 {
			break
		}
		var ids []string
		for _, ev := range batch {
			if got[ev.EventID] {
				t.Fatalf("同一事件被重复取出: %s", ev.EventID)
			}
			got[ev.EventID] = true
			ids = append(ids, ev.EventID)
		}
		p.AckReported(ids)
	}
	if len(got) != total {
		t.Fatalf("连续 Drain 应取出全部 %d 条 WAL 事件，实际 %d", total, len(got))
	}
	b := w.Backlog()
	if b.Pending != 0 || b.MaxPending < total {
		t.Fatalf("WAL 积压指标不正确: %+v", b)
	}
	if b.MaxPending > 0 && b.Bytes != 0 {
		t.Fatalf("ACK 后 WAL 磁盘占用应归零: %+v", b)
	}
}

// TestAuditPumpWALOverflowRefillsAfterDrain 验证队列满时事件只留在 WAL，Drain 后自动补充且不丢。
func TestAuditPumpWALOverflowRefillsAfterDrain(t *testing.T) {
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
	p.maxHigh = 1
	p.wal = newEventWAL(filepath.Join(dir, "wal"))
	var evs []model.BehaviorEvent
	for i := 0; i < 3; i++ {
		evs = append(evs, model.BehaviorEvent{
			EventID:  "wal-overflow-" + itoa64(int64(i)),
			Rule:     "BEH-001",
			Severity: model.Critical,
			Time:     time.Now(),
		})
	}
	safe := p.processEventsLocked(evs, map[string]int64{})
	if safe != tailer.ReadOffset() {
		t.Fatalf("WAL 全部成功后应提交完整读取偏移: safe=%d read=%d", safe, tailer.ReadOffset())
	}
	if len(p.highQueue) != 1 {
		t.Fatalf("内存队列应受 maxHigh=1 限制: %d", len(p.highQueue))
	}
	pending, _, _, _, _ := p.wal.Stats()
	if pending != 3 {
		t.Fatalf("WAL 应保留全部 3 条高危事件: %d", pending)
	}
	got := map[string]bool{}
	for round := 0; round < 6; round++ {
		batch := p.Drain()
		if len(batch) == 0 {
			break
		}
		var ids []string
		for _, ev := range batch {
			got[ev.EventID] = true
			ids = append(ids, ev.EventID)
		}
		p.AckReported(ids)
	}
	if len(got) != 3 {
		t.Fatalf("队列腾出空间后应从 WAL 补充剩余事件，实际取出 %d 条", len(got))
	}
}

// TestEventWALCapacityIndependentAndBatch 验证 WAL 独立容量上限与组提交前缀语义。
func TestEventWALCapacityIndependentAndBatch(t *testing.T) {
	dir := t.TempDir()
	w := newEventWALWithLimit(filepath.Join(dir, "wal"), 1)
	ev := model.BehaviorEvent{EventID: "cap-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	if err := w.Write(ev); !errors.Is(err, errWALFull) {
		t.Fatalf("超过 WAL 独立容量上限应返回 errWALFull，实际 %v", err)
	}
	if pending, _, _, _, _ := w.Stats(); pending != 0 {
		t.Fatalf("容量不足不得写入部分文件: %d", pending)
	}

	// 批量写入：容量只够第一条时返回已持久化前缀 1 与 errWALFull，不删除已写入事件。
	_, wrapped, _, err := prepareWALEvent(ev)
	if err != nil {
		t.Fatal(err)
	}
	w2 := newEventWALWithLimit(filepath.Join(dir, "wal2"), int64(len(wrapped))*2-1)
	batch := []model.BehaviorEvent{ev}
	for i := 1; i < 3; i++ {
		e := ev
		e.EventID = "cap-" + itoa64(int64(i+1))
		batch = append(batch, e)
	}
	persisted, err := w2.WriteBatch(batch)
	if persisted != 1 || !errors.Is(err, errWALFull) {
		t.Fatalf("批量写入容量不足应返回已持久化前缀 1 + errWALFull: persisted=%d err=%v", persisted, err)
	}
	if pending, _, _, _, _ := w2.Stats(); pending != 1 {
		t.Fatalf("WAL 应保留已成功持久化的事件: %d", pending)
	}
	// ACK 批量删除并同步目录。
	if n := w2.AckMany([]string{"cap-1", "not-exist"}); n != 1 {
		t.Fatalf("AckMany 应返回实际删除数 1，实际 %d", n)
	}
	if pending, _, _, acked, _ := w2.Stats(); pending != 0 || acked != 1 {
		t.Fatalf("ACK 后 WAL 应清空: pending=%d acked=%d", pending, acked)
	}
}
