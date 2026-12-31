package behavior

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestAuditFileIdentityDevInode(t *testing.T) {
	log := `type=SYSCALL msg=audit(1700000000.100:1): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd0000 a2=241 a3=1b6 items=1 ppid=100 pid=101 auid=0 uid=0 gid=0 euid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="sh" exe="/bin/sh" key=sentinel_file
type=PATH msg=audit(1700000000.100:1): item=0 name="/etc/cron.d/backdoor" inode=1234 dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=CREATE
type=EOE msg=audit(1700000000.100:1):
type=SYSCALL msg=audit(1700000000.200:2): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd0000 a2=241 a3=1b6 items=1 ppid=100 pid=101 auid=0 uid=0 gid=0 euid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="sh" exe="/bin/sh" key=sentinel_file
type=PATH msg=audit(1700000000.200:2): item=0 name="/etc/cron.d/backdoor" inode=5678 dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=CREATE
type=EOE msg=audit(1700000000.200:2):
`
	_, files, _ := ParseAuditLog([]byte(log))
	if len(files) != 2 {
		t.Fatalf("应解析出 2 条文件事件: %+v", files)
	}
	if files[0].Dev == 0 || files[0].Inode != 1234 || files[0].FileID() == "" {
		t.Fatalf("首条事件缺少 dev/inode 身份: %+v", files[0])
	}
	if files[1].Dev != files[0].Dev || files[1].Inode != 5678 {
		t.Fatalf("同路径不同 inode 应保留不同文件身份: %+v", files[1])
	}
	if files[0].FileID() == files[1].FileID() {
		t.Fatalf("文件被删除重建后 FileID 不得相同")
	}
	ev := model.BehaviorEvent{Rule: "BEH-008", Target: "/etc/cron.d/backdoor", Files: []model.FileEvent{files[0]}}
	ev2 := model.BehaviorEvent{Rule: "BEH-008", Target: "/etc/cron.d/backdoor", Files: []model.FileEvent{files[1]}}
	if EventFingerprint(ev) == EventFingerprint(ev2) {
		t.Fatalf("同路径不同文件身份的事件指纹应不同")
	}
	// 文件路径不含 inode 时不得伪造身份。
	if (model.FileEvent{Path: "/etc/shadow"}).FileID() != "" {
		t.Fatalf("未提供 dev/inode 时 FileID 必须为空")
	}
}

func TestIncidentPIDReuseAndUnconfirmedIdentity(t *testing.T) {
	tr := NewIncidentTracker("", "h1", "node-1", DefaultIncidentOptions())
	t0 := time.Now()
	keyA := model.ProcessKey{HostID: "h1", PID: 4242, StartTime: 1000}
	keyB := model.ProcessKey{HostID: "h1", PID: 4242, StartTime: 9000}
	incomplete := model.ProcessKey{HostID: "h1", PID: 4242, Incomplete: true}

	ev := func(id string, key *model.ProcessKey, at time.Time) model.BehaviorEvent {
		return model.BehaviorEvent{
			EventID: id, Time: at, Rule: "BEH-006", Severity: model.High,
			Title: "可疑命令", Target: "pid=4242 sh", Proc: key, Comm: "sh", Source: "auditd",
		}
	}
	tr.Feed([]model.BehaviorEvent{ev("e1", &keyA, t0)}, t0, true)
	// 同一 PID 但 StartTime 不同（PID 复用）→ 新 Incident，不得合并。
	tr.Feed([]model.BehaviorEvent{ev("e2", &keyB, t0.Add(time.Second))}, t0.Add(time.Second), true)
	// 同一 PID 但身份不完整（进程已退出，无法确认 StartTime）→ 也不得并入已确认节点。
	tr.Feed([]model.BehaviorEvent{ev("e3", &incomplete, t0.Add(2*time.Second))}, t0.Add(2*time.Second), true)

	all := tr.List()
	if len(all) != 3 {
		t.Fatalf("PID 复用与不完整身份均不得误合并，应保留 3 个节点: got %d", len(all))
	}
	strongCount := 0
	weakCount := 0
	for _, n := range all {
		switch n.CorrelationConfidence {
		case corrStrong:
			strongCount++
		case corrWeak:
			weakCount++
		default:
			t.Fatalf("独立节点应显式标注关联置信度: %+v", n)
		}
	}
	if strongCount != 2 || weakCount != 1 {
		t.Fatalf("完整身份应为 strong×2，不完整身份应为 weak×1: strong=%d weak=%d", strongCount, weakCount)
	}
}

func TestIncidentContainerInstanceIsolation(t *testing.T) {
	tr := NewIncidentTracker("", "h1", "node-1", DefaultIncidentOptions())
	t0 := time.Now()
	c1 := &model.ContainerRef{ID: "cid-aaa", Name: "web", Runtime: "docker", Key: "docker|web", InstanceKey: "docker|cid-aaa"}
	c2 := &model.ContainerRef{ID: "cid-bbb", Name: "web", Runtime: "docker", Key: "docker|web", InstanceKey: "docker|cid-bbb"}
	key := model.ProcessKey{HostID: "h1", PID: 77, StartTime: 555}
	ev := func(id string, c *model.ContainerRef, at time.Time) model.BehaviorEvent {
		return model.BehaviorEvent{
			EventID: id, Time: at, Rule: "BEH-001", Severity: model.Critical,
			Title: "Shell", Target: "pid=77 sh", Proc: &key, Comm: "sh", Container: c,
			Chain: []model.ProcNode{{PID: 10, Comm: "nginx", StartTime: 111}},
		}
	}
	tr.Feed([]model.BehaviorEvent{ev("e1", c1, t0)}, t0, true)
	tr.Feed([]model.BehaviorEvent{ev("e2", c2, t0.Add(time.Second))}, t0.Add(time.Second), true)
	all := tr.List()
	if len(all) != 2 {
		t.Fatalf("同一逻辑容器的不同实例不得合并: got %d", len(all))
	}
	if all[0].CorrelationKey != all[1].CorrelationKey {
		t.Fatalf("不同实例仍应共享逻辑 CorrelationKey")
	}
	// 即使 ID 字段相同，InstanceKey 不同（如 Pod UID 变化）也必须隔离。
	tr2 := NewIncidentTracker("", "h1", "node-1", DefaultIncidentOptions())
	p1 := &model.ContainerRef{ID: "same-id", Name: "web", Runtime: "containerd", Key: "containerd|pod-1|web", InstanceKey: "containerd|pod-1|same-id"}
	p2 := &model.ContainerRef{ID: "same-id", Name: "web", Runtime: "containerd", Key: "containerd|pod-2|web", InstanceKey: "containerd|pod-2|same-id"}
	e1 := model.BehaviorEvent{EventID: "p1", Time: t0, Rule: "BEH-001", Severity: model.High, Title: "sh", Target: "sh", Container: p1}
	e2 := model.BehaviorEvent{EventID: "p2", Time: t0.Add(time.Second), Rule: "BEH-001", Severity: model.High, Title: "sh", Target: "sh", Container: p2}
	tr2.Feed([]model.BehaviorEvent{e1}, t0, true)
	tr2.Feed([]model.BehaviorEvent{e2}, t0.Add(time.Second), true)
	if len(tr2.List()) != 2 {
		t.Fatalf("InstanceKey 不同不得合并: got %d", len(tr2.List()))
	}
}

func TestIncidentChainStartTimeStrongCorrelation(t *testing.T) {
	tr := NewIncidentTracker("", "h1", "node-1", DefaultIncidentOptions())
	t0 := time.Now()
	keyBash := model.ProcessKey{HostID: "h1", PID: 102, StartTime: 200}
	keyCurl := model.ProcessKey{HostID: "h1", PID: 103, StartTime: 300}
	chain := []model.ProcNode{
		{PID: 100, Comm: "nginx", StartTime: 100},
		{PID: 102, Comm: "bash", StartTime: 200},
	}
	e1 := model.BehaviorEvent{
		EventID: "e1", Time: t0, Rule: "BEH-001", Severity: model.Critical,
		Title: "Shell", Target: "pid=102 bash", Proc: &keyBash, Comm: "bash", Chain: chain,
	}
	e2 := model.BehaviorEvent{
		EventID: "e2", Time: t0.Add(5 * time.Second), Rule: "BEH-002", Severity: model.High,
		Title: "curl", Target: "pid=103 curl", Proc: &keyCurl, Comm: "curl",
		Chain: append(append([]model.ProcNode(nil), chain...), model.ProcNode{PID: 103, Comm: "curl", StartTime: 300}),
	}
	tr.Feed([]model.BehaviorEvent{e1}, t0, true)
	nodes := tr.Feed([]model.BehaviorEvent{e2}, t0.Add(5*time.Second), true)
	if len(nodes) != 1 || nodes[0].Count != 2 {
		t.Fatalf("同一进程链（含 StartTime）的后续行为应合并: %+v", nodes)
	}
	if nodes[0].CorrelationConfidence != corrStrong {
		t.Fatalf("完整 ProcessKey 链命中应为 strong，实际 %s", nodes[0].CorrelationConfidence)
	}
}

func TestIncidentTimeOnlyAndWeakCorrelation(t *testing.T) {
	tr := NewIncidentTracker("", "h1", "node-1", DefaultIncidentOptions())
	t0 := time.Now()
	// 无任何进程身份：仅同关联键时间窗 → time_only。
	noID := func(id string, at time.Time) model.BehaviorEvent {
		return model.BehaviorEvent{
			EventID: id, Time: at, Rule: "BEH-020", Severity: model.High,
			Title: "健康异常", Target: "agent", Comm: "sentinel-agent", Source: "health",
		}
	}
	tr.Feed([]model.BehaviorEvent{noID("h1", t0)}, t0, true)
	nodes := tr.Feed([]model.BehaviorEvent{noID("h2", t0.Add(3*time.Second))}, t0.Add(3*time.Second), true)
	if len(nodes) != 1 || nodes[0].CorrelationConfidence != corrTimeOnly {
		t.Fatalf("无身份证据的窗口关联应标记 time_only: %+v", nodes)
	}

	// 不完整身份的进程链 PID 重叠 → weak。
	tr2 := NewIncidentTracker("", "h1", "node-1", DefaultIncidentOptions())
	weakEv := func(id string, chain []model.ProcNode, at time.Time) model.BehaviorEvent {
		return model.BehaviorEvent{
			EventID: id, Time: at, Rule: "BEH-001", Severity: model.High,
			Title: "Shell", Target: "sh", Chain: chain,
		}
	}
	c1 := []model.ProcNode{{PID: 10, Comm: "nginx"}, {PID: 11, Comm: "sh"}}
	c2 := []model.ProcNode{{PID: 10, Comm: "nginx"}, {PID: 11, Comm: "sh"}, {PID: 12, Comm: "curl"}}
	tr2.Feed([]model.BehaviorEvent{weakEv("w1", c1, t0)}, t0, true)
	nodes = tr2.Feed([]model.BehaviorEvent{weakEv("w2", c2, t0.Add(4*time.Second))}, t0.Add(4*time.Second), true)
	if len(nodes) != 1 || nodes[0].CorrelationConfidence != corrWeak {
		t.Fatalf("不完整身份的链重叠应标记 weak: %+v", nodes)
	}
}

func TestBuildChainPreservesStartTime(t *testing.T) {
	dir := t.TempDir()
	fields := func(pid, ppid, start string) string {
		f := make([]string, 20)
		for i := range f {
			f[i] = "0"
		}
		f[0] = "S"
		f[1] = ppid // /proc/<pid>/stat 第 4 字段（rest[1]）
		f[19] = start
		return fmt.Sprintf("%s (%s) %s\n", pid, "nginx", strings.Join(f, " "))
	}
	writeFile(t, dir, "proc/10/stat", fields("10", "1", "111"))
	writeFile(t, dir, "proc/11/stat", fields("11", "10", "222"))
	root := fsutil.NewRoot(dir)
	snap := Collect(root, 0)
	if snap == nil || snap.Procs[10].StartTime != 111 || snap.Procs[11].StartTime != 222 {
		t.Fatalf("快照应读取 StartTime: %+v", snap)
	}
	chain := buildChain(snap, snap.Procs[11])
	if len(chain) != 2 || chain[0].StartTime != 111 || chain[1].StartTime != 222 {
		t.Fatalf("进程链应保留每个节点的 StartTime: %+v", chain)
	}
	ref := ProcRefFromNode(chain[1], "h1")
	if ref.Key.StartTime != 222 || ref.Key.Incomplete {
		t.Fatalf("ProcRef 应保留完整 ProcessKey: %+v", ref.Key)
	}
	p := snap.Procs[11]
	p.IdentityIncomplete = true
	chain2 := buildChainWithGrave(snap, p, nil)
	last := chain2[len(chain2)-1]
	if last.StartTime != 0 {
		t.Fatalf("IdentityIncomplete 时链节点不得携带 StartTime: %+v", last)
	}
	if ProcRefFromProc(p, "h1").Key.Incomplete != true {
		t.Fatalf("ProcRefFromProc 应标记身份不完整")
	}
}
