package behavior

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 任务书 §9/§10：游标持久化失败必须返回错误且不得推进内存偏移，恢复后可重试成功。
func TestAuditCursorCommitReturnsErrorAndRetries(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(logPath, []byte("type=EOE msg=audit(1700000000.000:1):\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 游标父路径是一个普通文件 → MkdirAll/写入必然失败。
	bad := NewPersistentAuditTailerWithConfig(logPath, filepath.Join(blocker, "cursor.json"), DefaultAuditAssemblyConfig())
	if _, _, _, err := bad.Poll(); err == nil {
		t.Fatalf("初始游标保存失败时 Poll 必须返回错误")
	}

	statePath := filepath.Join(dir, "cursor.json")
	tailer := NewPersistentAuditTailerWithConfig(logPath, statePath, DefaultAuditAssemblyConfig())
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatalf("正常初始游标不应失败: %v", err)
	}
	appendAudit(t, logPath, "type=EOE msg=audit(1700000000.100:2):\n")
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatal(err)
	}
	before := tailer.CommittedOffset()
	if tailer.ReadOffset() <= before {
		t.Fatalf("测试前置条件失败: readPos=%d committed=%d", tailer.ReadOffset(), before)
	}
	// 让 Commit 的游标落盘失败：不得推进内存偏移。
	tailer.StatePath = filepath.Join(blocker, "cursor.json")
	if err := tailer.Commit(); err == nil {
		t.Fatalf("游标落盘失败时 Commit 必须返回错误")
	}
	if tailer.CommittedOffset() != before {
		t.Fatalf("游标落盘失败不得推进内存偏移: before=%d after=%d", before, tailer.CommittedOffset())
	}
	// 恢复可写路径后重试成功。
	tailer.StatePath = statePath
	if err := tailer.Commit(); err != nil {
		t.Fatalf("恢复路径后 Commit 应成功: %v", err)
	}
	if tailer.CommittedOffset() != tailer.ReadOffset() {
		t.Fatalf("Commit 成功后偏移应推进到 readPos: committed=%d read=%d", tailer.CommittedOffset(), tailer.ReadOffset())
	}
	// 新实例应从持久化游标续读（而非从末尾重新开始）。
	tailer2 := NewPersistentAuditTailerWithConfig(logPath, statePath, DefaultAuditAssemblyConfig())
	if _, _, _, err := tailer2.Poll(); err != nil {
		t.Fatal(err)
	}
	if tailer2.CommittedOffset() != tailer.CommittedOffset() {
		t.Fatalf("新实例应读取到已持久化游标: got=%d want=%d", tailer2.CommittedOffset(), tailer.CommittedOffset())
	}
}

// 任务书 §8：超时未收到 EOE 的事件必须标记为 expired，完整事件标记 complete，不得伪装。
func TestAuditIncompleteEventMarkedExpired(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	cfg := DefaultAuditAssemblyConfig()
	cfg.PendingTTL = 20 * time.Millisecond
	tailer := newEOESeededTailer(t, logPath, cfg)

	// 1) 完整事件：SYSCALL + EOE → completeness=complete。
	appendAudit(t, logPath,
		"type=SYSCALL msg=audit(1700000000.200:500): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=700 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"curl\" exe=\"/usr/bin/curl\" key=\"sentinel_exec\"\n"+
			"type=EOE msg=audit(1700000000.200:500):\n")
	execs, _, _, err := tailer.Poll()
	if err != nil || len(execs) != 1 {
		t.Fatalf("完整事件应输出: execs=%+v err=%v", execs, err)
	}
	if execs[0].Completeness != CompletenessComplete {
		t.Fatalf("完整事件 completeness 应为 complete，实际 %q", execs[0].Completeness)
	}
	if err := tailer.Commit(); err != nil {
		t.Fatal(err)
	}

	// 2) 不完整事件：只有 SYSCALL，始终没有 EOE → 等待 TTL 超时后按 expired 输出。
	appendAudit(t, logPath,
		"type=SYSCALL msg=audit(1700000000.300:501): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=701 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"wget\" exe=\"/usr/bin/wget\" key=\"sentinel_exec\"\n")
	execs, _, _, err = tailer.Poll()
	if err != nil || len(execs) != 0 {
		t.Fatalf("EOE 未到不应提前输出: execs=%+v err=%v", execs, err)
	}
	time.Sleep(35 * time.Millisecond)
	// 追加一条新事件触发本轮解析。
	appendAudit(t, logPath, "type=EOE msg=audit(1700000000.400:502):\n")
	execs, _, _, err = tailer.Poll()
	if err != nil {
		t.Fatal(err)
	}
	var expired *model.ExecEvent
	for i := range execs {
		if execs[i].Comm == "wget" {
			expired = &execs[i]
		}
	}
	if expired == nil {
		t.Fatalf("超时事件应按不完整证据输出（不得静默丢弃）: %+v", execs)
	}
	if expired.Completeness != CompletenessExpired {
		t.Fatalf("超时事件 completeness 应为 expired，实际 %q", expired.Completeness)
	}
	if st := tailer.AssemblyStats(); st.ExpiredPending == 0 {
		t.Fatalf("应统计超时未完整事件: %+v", st)
	}
}

// 任务书 §2/§3：快照完整性与深检完整性分离；只有快照完整才清理已退出进程基线，
// 已枚举但未深检的服务进程保留旧基线（不误判退出）。
func TestProcStateSnapshotVsDeepBaseline(t *testing.T) {
	dir := t.TempDir()
	makeServiceProc(t, dir, 100, "nginx", "")
	makeServiceProc(t, dir, 200, "nginx", "")
	root := fsutil.NewRoot(dir)
	opt := DefaultProcStateOptions()
	opt.MaxProcs = 1
	w := NewProcStateWatcherWithOptions(opt)
	now := time.Now()

	// 第 1 轮：只深检 1 个服务进程 → 快照完整、深检不完整。
	_ = w.ObserveWithBudget(root, "h", now, nil, true)
	res := w.ScanResult()
	if !res.SnapshotComplete || res.DeepScanComplete || res.Complete {
		t.Fatalf("第 1 轮应 SnapshotComplete=true DeepScanComplete=false: %+v", res)
	}
	if len(res.Enumerated) != 2 {
		t.Fatalf("应枚举到 2 个服务进程: %+v", res.Enumerated)
	}
	// 第 2 轮：轮转检查另一个 → 两个基线都存在。
	_ = w.ObserveWithBudget(root, "h", now.Add(time.Second), nil, true)
	if len(w.prev) != 2 {
		t.Fatalf("轮转后应有两个进程基线: %d", len(w.prev))
	}
	// 第 3 轮起：两个进程都在，但每轮只能深检 1 个；未深检者的基线不得被清理。
	_ = w.ObserveWithBudget(root, "h", now.Add(2*time.Second), nil, true)
	res = w.ScanResult()
	if !res.SnapshotComplete || res.DeepScanComplete {
		t.Fatalf("深检截断但快照完整: %+v", res)
	}
	if len(w.prev) != 2 {
		t.Fatalf("已枚举但未深检的服务进程基线不得被清理: prev=%d", len(w.prev))
	}

	// 进程 100 真正退出（枚举中不再出现）：快照完整时允许清理其基线，进程 200 保留。
	if err := os.RemoveAll(filepath.Join(dir, "proc", "100")); err != nil {
		t.Fatal(err)
	}
	_ = w.ObserveWithBudget(root, "h", now.Add(3*time.Second), nil, true)
	res = w.ScanResult()
	if !res.SnapshotComplete {
		t.Fatalf("枚举应完整: %+v", res)
	}
	if len(w.prev) != 1 {
		t.Fatalf("已退出进程基线应被清理且仅保留存在的进程: prev=%d", len(w.prev))
	}
	for k := range w.prev {
		if strings.HasPrefix(k, "|100|") {
			t.Fatalf("已退出进程 100 基线未清理: %v", w.prev)
		}
	}
}

// 任务书 §3：进程枚举不完整（/proc 截断）时不得清理任何历史基线。
func TestProcStateIncompleteEnumerationKeepsBaseline(t *testing.T) {
	dir := t.TempDir()
	makeServiceProc(t, dir, 100, "nginx", "")
	makeServiceProc(t, dir, 200, "nginx", "")
	root := fsutil.NewRoot(dir)
	opt := DefaultProcStateOptions()
	opt.LightMaxProcs = 3
	w := NewProcStateWatcherWithOptions(opt)
	now := time.Now()
	_ = w.ObserveWithBudget(root, "h", now, nil, true)
	if len(w.prev) != 2 {
		t.Fatalf("首轮应建立 2 个基线: %d", len(w.prev))
	}
	// 进程 100 消失，同时新增多个进程导致 /proc 目录枚举超过 LightMaxProcs 被截断。
	if err := os.RemoveAll(filepath.Join(dir, "proc", "100")); err != nil {
		t.Fatal(err)
	}
	for _, pid := range []int{300, 400, 500, 600} {
		makeServiceProc(t, dir, pid, "nginx", "")
	}
	_ = w.ObserveWithBudget(root, "h", now.Add(time.Second), nil, true)
	res := w.ScanResult()
	if res.SnapshotComplete || res.Complete {
		t.Fatalf("目录截断应标记 SnapshotComplete=false: %+v", res)
	}
	if _, ok := w.prev["|100|10000"]; !ok {
		t.Fatalf("枚举不完整时不得清理历史基线（进程 100 基线应保留）: %v", w.prev)
	}
}

// 任务书 §10：入侵节点 pending 随状态持久化，重启后补发，ACK 后清除且不再补发。
func TestIncidentPendingPersistedUntilAck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "incidents.json")
	now := time.Now()
	key := model.ProcessKey{HostID: "h1", PID: 100, StartTime: 12345}
	ev := model.BehaviorEvent{
		EventID:  "ev-pending-1",
		Source:   "auditd",
		Rule:     "BEH-001",
		Severity: model.Critical,
		Title:    "Web 服务进程派生 Shell 子进程",
		Target:   "pid=100 sh",
		Time:     now,
		Proc:     &key,
		Chain: []model.ProcNode{
			{PID: 99, Comm: "nginx"},
			{PID: 100, Comm: "sh"},
		},
	}
	tr := NewIncidentTracker(path, "h1", "node-1", DefaultIncidentOptions())
	nodes := tr.Feed([]model.BehaviorEvent{ev}, now, true)
	if len(nodes) != 1 {
		t.Fatalf("应生成 1 个入侵节点: %+v", nodes)
	}
	if pend := tr.PendingNodes(); len(pend) != 1 || pend[0].IncidentID != nodes[0].IncidentID {
		t.Fatalf("上报前应处于 pending: %+v", pend)
	}
	// 文件里应持久化 pending。
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f incidentFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Pending) != 1 || f.Pending[0] != nodes[0].IncidentID {
		t.Fatalf("incidents.json 应持久化 pending: %+v", f.Pending)
	}
	// 模拟进程崩溃/重启：新实例加载后仍能取到待确认节点（补发）。
	tr2 := NewIncidentTracker(path, "h1", "node-1", DefaultIncidentOptions())
	pend := tr2.PendingNodes()
	if len(pend) != 1 || pend[0].IncidentID != nodes[0].IncidentID {
		t.Fatalf("重启后应恢复 pending 节点用于补发: %+v", pend)
	}
	// 上报成功后 ACK：pending 清除并落盘，重启后不再补发。
	tr2.Ack([]string{nodes[0].IncidentID})
	if len(tr2.PendingNodes()) != 0 {
		t.Fatalf("ACK 后 pending 应清空: %+v", tr2.PendingNodes())
	}
	tr3 := NewIncidentTracker(path, "h1", "node-1", DefaultIncidentOptions())
	if len(tr3.PendingNodes()) != 0 {
		t.Fatalf("ACK 落盘后重启不应再补发: %+v", tr3.PendingNodes())
	}
	// 节点本身仍保留（未删除证据）。
	if _, ok := tr3.Get(nodes[0].IncidentID); !ok {
		t.Fatalf("ACK 只清除待确认标记，不应删除入侵节点")
	}
}
