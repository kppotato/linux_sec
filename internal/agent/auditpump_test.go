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
	p := &auditPump{maxHigh: 3, maxLow: 3}
	low := func(i int) model.BehaviorEvent {
		return model.BehaviorEvent{Rule: "BEH-low", Severity: model.Medium, Time: time.Now(), Detail: string(rune('a' + i))}
	}
	high := func(i int) model.BehaviorEvent {
		return model.BehaviorEvent{Rule: "BEH-high", Severity: model.Critical, Time: time.Now(), Detail: string(rune('A' + i))}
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
	// 高危队列满时也必须有界并记录丢弃，不无限增长。
	p.enqueueLocked([]model.BehaviorEvent{high(0), high(1), high(2), high(3)})
	_, _, dropped, _ = p.QueueStats()
	if dropped != 2 || len(p.highQueue) != 3 {
		t.Fatalf("高危队列超限应淘汰最旧并计数: dropped=%d len=%d", dropped, len(p.highQueue))
	}
}

func TestAuditPumpBackpressureDoesNotCommitCursor(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	statePath := filepath.Join(dir, "audit-cursor.json")
	// 写入一条合法 execve 记录。
	line := "type=SYSCALL msg=audit(1700000000.100:42): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=999 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"sh\" exe=\"/bin/sh\" key=\"sentinel_exec\"\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := behavior.NewPersistentAuditTailer(logPath, statePath)
	p := newAuditPump(nil, "host", tailer)
	// 队列已满（达到 90% 阈值）→ 暂停消费且不推进游标。
	p.maxHigh = 1
	p.maxLow = 1
	p.enqueueLocked([]model.BehaviorEvent{{Rule: "BEH-001", Severity: model.Critical}})
	p.pollOnce()
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("背压时不应提交游标，避免重启后漏采")
	}
	// 清空队列后应正常消费并提交游标。
	p.Drain()
	p.pollOnce()
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("恢复消费后应提交游标: %v", err)
	}
}
