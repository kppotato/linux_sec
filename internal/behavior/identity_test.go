package behavior

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestEnrichProcessKeys(t *testing.T) {
	dir := t.TempDir()
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[1] = "1"
	fields[19] = "12345"
	fields[0] = "S"
	stat := fmt.Sprintf("100 (nginx) %s\n", strings.Join(fields, " "))
	writeFile(t, dir, "proc/100/stat", stat)
	root := fsutil.NewRoot(dir)

	execs := []model.ExecEvent{
		{Proc: model.ProcessKey{PID: 100, Incomplete: true}},
		{Proc: model.ProcessKey{PID: 999, Incomplete: true}},
	}
	EnrichProcessKeys(root, "host-1", execs, nil, nil)
	if execs[0].Proc.HostID != "host-1" || execs[0].Proc.StartTime != 12345 || execs[0].Proc.Incomplete {
		t.Fatalf("应从 /proc 补齐完整 ProcessKey: %+v", execs[0].Proc)
	}
	if !execs[1].Proc.Incomplete || execs[1].Proc.StartTime != 0 {
		t.Fatalf("进程已退出时应保留 Incomplete=true: %+v", execs[1].Proc)
	}
	if execs[0].Proc.Key() == execs[1].Proc.Key() {
		t.Fatalf("不完整身份不得与已确认身份的 Key 碰撞")
	}
}

func TestIncidentCrossSourceDedup(t *testing.T) {
	tr := NewIncidentTracker("", "host-1", "node-1", DefaultIncidentOptions())
	now := time.Now()
	key := model.ProcessKey{HostID: "host-1", PID: 100, StartTime: 12345}
	makeEvent := func(eventID, source string, k *model.ProcessKey) model.BehaviorEvent {
		return model.BehaviorEvent{
			EventID:  eventID,
			Source:   source,
			Rule:     "BEH-001",
			Severity: model.High,
			Title:    "Web 服务进程派生 Shell 子进程",
			Target:   "pid=100 sh",
			Time:     now,
			Proc:     k,
			Chain: []model.ProcNode{
				{PID: 99, Comm: "nginx"},
				{PID: 100, Comm: "sh"},
			},
		}
	}
	// 1) 快照先到，auditd 随后以相同 EventID 到达：只计一次并升级为 auditd 证据。
	tr.Feed([]model.BehaviorEvent{makeEvent("ev-1", "proc-snapshot", &key)}, now, true)
	tr.Feed([]model.BehaviorEvent{makeEvent("ev-1", "auditd", &key)}, now.Add(100*time.Millisecond), true)
	nodes := tr.List()
	if len(nodes) != 1 || nodes[0].Count != 1 || len(nodes[0].Signals) != 1 {
		t.Fatalf("相同 EventID 不应重复计数: %+v", nodes)
	}
	if nodes[0].Signals[0].Source != "auditd" {
		t.Fatalf("应优先保留 auditd 精确证据: %+v", nodes[0].Signals[0])
	}

	// 2) 不同 EventID 但相同完整 ProcessKey + 规则，2s 内视为同一次行为。
	tr.Feed([]model.BehaviorEvent{makeEvent("ev-2", "proc-snapshot", &key)}, now.Add(200*time.Millisecond), true)
	if tr.List()[0].Count != 1 {
		t.Fatalf("相同完整身份 + 规则在 2s 内应跨源去重: count=%d", tr.List()[0].Count)
	}

	// 3) 不完整身份不得按身份合并，必须各自保留。
	incomplete := model.ProcessKey{HostID: "host-1", PID: 100}
	tr.Feed([]model.BehaviorEvent{makeEvent("ev-3", "auditd", &incomplete)}, now.Add(300*time.Millisecond), true)
	if tr.List()[0].Count != 2 {
		t.Fatalf("不完整身份不应误判为同一进程: count=%d", tr.List()[0].Count)
	}

	// 4) 超过跨源窗口后，同一完整身份的新行为应独立记录。
	tr.Feed([]model.BehaviorEvent{makeEvent("ev-4", "auditd", &key)}, now.Add(3*time.Second), true)
	if tr.List()[0].Count != 3 {
		t.Fatalf("跨源窗口外的新事件应正常计数: count=%d", tr.List()[0].Count)
	}
}

func TestProcessKeyIncompleteIsolation(t *testing.T) {
	complete := model.ProcessKey{HostID: "h", PID: 10, StartTime: 5}
	incomplete := model.ProcessKey{HostID: "h", PID: 10, StartTime: 5, Incomplete: true}
	if complete.Key() == incomplete.Key() {
		t.Fatalf("Incomplete 标记必须体现在 Key 中，避免误合并")
	}
}
