package behavior

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func auditLog(records ...string) []byte {
	return []byte(strings.Join(records, "\n"))
}

func TestAuditArchMapping(t *testing.T) {
	// aarch64 openat=56（写 /etc/cron.d/x）与 execve=221。
	log := auditLog(
		`type=SYSCALL msg=audit(1700000000.100:1): arch=c00000b7 syscall=56 success=yes exit=3 a0=ffffff9c a1=7f a2=241 a3=1b6 ppid=1 pid=300 uid=0 gid=0 euid=0 exe="/usr/sbin/nginx" key="sentinel_file"`,
		`type=PATH msg=audit(1700000000.100:1): item=0 name="/etc/cron.d/x" inode=1 nametype=CREATE`,
		`type=SYSCALL msg=audit(1700000001.100:2): arch=c00000b7 syscall=221 success=yes exit=0 a0=0 ppid=1 pid=301 uid=0 gid=0 euid=0 exe="/usr/bin/curl" key="sentinel_exec"`,
		`type=EXECVE msg=audit(1700000001.100:2): argc=2 a0="curl" a1="http://x/a.sh"`,
		// i386 execve=11
		`type=SYSCALL msg=audit(1700000002.100:3): arch=40000003 syscall=11 success=yes exit=0 a0=0 ppid=1 pid=302 uid=0 gid=0 euid=0 exe="/bin/sh" key="sentinel_exec"`,
		`type=EXECVE msg=audit(1700000002.100:3): argc=2 a0="sh" a1="-c"`,
	)
	execs, files, _, stats := ParseAuditLogWithStats(log)
	if len(files) != 1 || files[0].Path != "/etc/cron.d/x" || files[0].Operation != "create" {
		t.Fatalf("aarch64 openat 解析错误: %+v", files)
	}
	if len(execs) != 2 || execs[0].Proc.PID != 301 || execs[1].Proc.PID != 302 {
		t.Fatalf("aarch64/i386 execve 解析错误: %+v", execs)
	}
	if stats.Unsupported != 0 {
		t.Fatalf("已知架构不应有 unsupported: %+v", stats)
	}

	// 未知架构 / 未知 syscall 必须显式计入 Unsupported，不能静默当成功。
	unknown := auditLog(
		`type=SYSCALL msg=audit(1700000003.100:4): arch=deadbeef syscall=59 success=yes exit=0 ppid=1 pid=400 uid=0 euid=0 exe="/bin/sh" key="sentinel_exec"`,
		`type=SYSCALL msg=audit(1700000004.100:5): arch=c000003e syscall=9999 success=yes exit=0 ppid=1 pid=401 uid=0 euid=0 exe="/bin/sh" key="sentinel_exec"`,
	)
	execs, files, nets, stats := ParseAuditLogWithStats(unknown)
	if len(execs)+len(files)+len(nets) != 0 {
		t.Fatalf("未知架构/编号不应产生事件: execs=%d files=%d nets=%d", len(execs), len(files), len(nets))
	}
	if stats.Unsupported != 2 {
		t.Fatalf("未知架构/未知 syscall 应计入 Unsupported=2，实际 %d", stats.Unsupported)
	}
}

func TestAuditOpenat2Unknown(t *testing.T) {
	log := auditLog(
		`type=SYSCALL msg=audit(1700000010.000:10): arch=c000003e syscall=437 success=yes exit=3 a0=ffffff9c a1=7f a2=7f a3=18 ppid=1 pid=300 uid=0 gid=0 euid=0 exe="/usr/sbin/nginx" key="sentinel_file"`,
		`type=PATH msg=audit(1700000010.000:10): item=0 name="/etc/passwd" inode=1 nametype=NORMAL`,
	)
	_, files, _, _ := ParseAuditLogWithStats(log)
	if len(files) != 1 {
		t.Fatalf("openat2 应产生 1 条 unknown 文件事件: %+v", files)
	}
	if files[0].Operation != "unknown" {
		t.Fatalf("openat2 无法确定写入属性时应标记 unknown，实际 %q", files[0].Operation)
	}
	if evs := EvaluateFileEvents(files, "h"); len(evs) != 0 {
		t.Fatalf("openat2 unknown 操作不应产生高危告警: %+v", evs)
	}
}

func TestAuditNetEventsAndProto(t *testing.T) {
	log := auditLog(
		// connect 成功
		`type=SYSCALL msg=audit(1700000020.000:20): arch=c000003e syscall=42 success=yes exit=0 a0=3 a1=7f a2=16 a3=0 ppid=1 pid=300 uid=0 gid=0 euid=0 exe="/bin/bash" key="sentinel_net"`,
		`type=SOCKADDR msg=audit(1700000020.000:20): saddr=0200115C01020304`,
		// connect 失败（EINPROGRESS）
		`type=SYSCALL msg=audit(1700000021.000:21): arch=c000003e syscall=42 success=no exit=-115 a0=4 a1=7f a2=16 a3=0 ppid=1 pid=300 uid=0 gid=0 euid=0 exe="/bin/bash" key="sentinel_net"`,
		`type=SOCKADDR msg=audit(1700000021.000:21): saddr=0200115C01020304`,
		// accept4 入站
		`type=SYSCALL msg=audit(1700000022.000:22): arch=c000003e syscall=288 success=yes exit=5 a0=3 a1=7f a2=7f a3=800 ppid=1 pid=400 uid=0 gid=0 euid=0 exe="/usr/sbin/nginx" key="sentinel_net"`,
		`type=SOCKADDR msg=audit(1700000022.000:22): saddr=02000FA0C0A80101`,
		// bind 监听
		`type=SYSCALL msg=audit(1700000023.000:23): arch=c000003e syscall=49 success=yes exit=0 a0=4 a1=7f a2=16 a3=0 ppid=1 pid=401 uid=0 gid=0 euid=0 exe="/usr/sbin/nginx" key="sentinel_net"`,
		`type=SOCKADDR msg=audit(1700000023.000:23): saddr=0200005000000000`,
	)
	_, _, nets, _ := ParseAuditLogWithStats(log)
	if len(nets) != 4 {
		t.Fatalf("应解析 4 条网络事件，实际 %d: %+v", len(nets), nets)
	}
	if nets[0].Direction != "outbound" || nets[0].State != "established" || nets[0].RemoteIP != "1.2.3.4" || nets[0].RemotePort != 4444 || nets[0].FD != 3 {
		t.Fatalf("connect 成功事件错误: %+v", nets[0])
	}
	if nets[1].State != "failed" || nets[1].Success {
		t.Fatalf("connect 失败事件应标记 failed: %+v", nets[1])
	}
	if nets[2].Direction != "inbound" || nets[2].State != "established" || nets[2].RemoteIP != "192.168.1.1" || nets[2].RemotePort != 4000 || nets[2].FD != 5 {
		t.Fatalf("accept4 入站事件错误: %+v", nets[2])
	}
	if nets[3].Direction != "listen" || nets[3].LocalPort != 80 || nets[3].LocalIP != "0.0.0.0" {
		t.Fatalf("bind 监听事件错误: %+v", nets[3])
	}
	// 失败连接不应产生告警；成功的 bash 反连应产生 BEH-014。
	evs := EvaluateNetEvents(nets, "h")
	if len(evs) != 1 || evs[0].Rule != "BEH-014" {
		t.Fatalf("仅成功的外联应告警 BEH-014: %+v", evs)
	}
	if evs[0].EventID != nets[0].EventID {
		t.Fatalf("行为事件应沿用源事件 EventID（含 audit seq）: %q vs %q", evs[0].EventID, nets[0].EventID)
	}

	// UDP 协议反查：fd=3 -> socket:[999] -> /proc/300/net/udp 中 inode=999。
	dir := t.TempDir()
	writeFile(t, dir, "proc/300/net/udp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 999 1 0 100 0 0 10 0\n")
	if err := os.MkdirAll(filepath.Join(dir, "proc", "300", "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[999]", filepath.Join(dir, "proc", "300", "fd", "3")); err != nil {
		t.Skipf("当前平台无法创建 symlink，跳过 UDP 协议反查测试: %v", err)
	}
	ev := model.NetEvent{FD: 3, Proto: "tcp", Proc: model.ProcessKey{PID: 300}, Direction: "outbound"}
	ResolveNetProto(fsutil.NewRoot(dir), &ev)
	if ev.Proto != "udp" {
		t.Fatalf("fd 反查应得到 udp，实际 %q", ev.Proto)
	}
}

func TestAuditEventIDUnique(t *testing.T) {
	// 同一进程、同一时间戳、不同 seq 与不同文件 → EventID 必须不同。
	log := auditLog(
		`type=SYSCALL msg=audit(1700000030.000:30): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f a2=241 a3=1b6 ppid=1 pid=300 uid=0 gid=0 euid=0 exe="/usr/sbin/nginx" key="sentinel_file"`,
		`type=PATH msg=audit(1700000030.000:30): item=0 name="/etc/cron.d/a" inode=1 nametype=CREATE`,
		`type=SYSCALL msg=audit(1700000030.000:31): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f a2=241 a3=1b6 ppid=1 pid=300 uid=0 gid=0 euid=0 exe="/usr/sbin/nginx" key="sentinel_file"`,
		`type=PATH msg=audit(1700000030.000:31): item=0 name="/etc/cron.d/b" inode=2 nametype=CREATE`,
		`type=SYSCALL msg=audit(1700000030.000:32): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f a2=241 a3=1b6 ppid=1 pid=300 uid=0 gid=0 euid=0 exe="/usr/sbin/nginx" key="sentinel_file"`,
		`type=PATH msg=audit(1700000030.000:32): item=0 name="/etc/cron.d/a" inode=1 nametype=CREATE`,
	)
	_, files, _, _ := ParseAuditLogWithStats(log)
	if len(files) != 3 {
		t.Fatalf("应解析 3 条文件事件，实际 %d", len(files))
	}
	ids := map[string]bool{}
	for _, f := range files {
		if f.EventID == "" {
			t.Fatalf("文件事件缺少 EventID")
		}
		if ids[f.EventID] {
			t.Fatalf("同一进程同一时间戳的不同操作 EventID 碰撞: %s", f.EventID)
		}
		ids[f.EventID] = true
	}
	evs := EvaluateFileEvents(files, "h")
	if len(evs) != 3 {
		t.Fatalf("3 条服务进程写敏感文件应产生 3 条行为事件: %d", len(evs))
	}
	evIDs := map[string]bool{}
	for _, e := range evs {
		if evIDs[e.EventID] {
			t.Fatalf("行为事件 EventID 碰撞: %s", e.EventID)
		}
		evIDs[e.EventID] = true
	}
}

func TestAuditTailerCursorResume(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	state := filepath.Join(dir, "audit-cursor.json")
	execLine := func(seq, pid, exe string) string {
		return `type=SYSCALL msg=audit(1700000100.000:` + seq + `): arch=c000003e syscall=59 success=yes exit=0 a0=0 ppid=1 pid=` + pid + ` uid=0 gid=0 euid=0 exe="` + exe + `" key="sentinel_exec"` + "\n" +
			`type=EXECVE msg=audit(1700000100.000:` + seq + `): argc=1 a0="` + exe + `"` + "\n"
	}
	if err := os.WriteFile(path, []byte(execLine("1", "100", "/usr/bin/id")), 0o644); err != nil {
		t.Fatal(err)
	}
	tl := NewPersistentAuditTailer(path, state)
	// 首次运行从末尾开始，不回放历史。
	if execs, _, _, err := tl.Poll(); err != nil || len(execs) != 0 {
		t.Fatalf("首次 Poll 不应回放历史: execs=%d err=%v", len(execs), err)
	}
	appendLine := func(s string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(s)
		f.Close()
	}
	appendLine(execLine("2", "200", "/usr/bin/curl"))
	execs, _, _, err := tl.Poll()
	if err != nil || len(execs) != 1 || execs[0].Proc.PID != 200 {
		t.Fatalf("应读取新增事件: execs=%+v err=%v", execs, err)
	}
	tl.Commit()
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("Commit 后应持久化游标: %v", err)
	}

	// 模拟 Agent 停机期间又产生事件（PID 300）：新实例从持久化游标续读，不跳过、不回放旧事件。
	appendLine(execLine("3", "300", "/usr/bin/wget"))
	tl2 := NewPersistentAuditTailer(path, state)
	execs, _, _, err = tl2.Poll()
	if err != nil || len(execs) != 1 || execs[0].Proc.PID != 300 {
		t.Fatalf("重启后应从游标续读停机期间事件: execs=%+v err=%v", execs, err)
	}
	tl2.Commit()
	// 再次重启且无新事件 → 不重复回放。
	tl3 := NewPersistentAuditTailer(path, state)
	if execs, _, _, _ := tl3.Poll(); len(execs) != 0 {
		t.Fatalf("无新日志时不应重复回放: %+v", execs)
	}
}

func TestAuditTailerRotation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 无 inode 概念，跳过轮转检测测试")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	state := filepath.Join(dir, "audit-cursor.json")
	execLine := func(seq, pid string) string {
		return `type=SYSCALL msg=audit(1700000200.000:` + seq + `): arch=c000003e syscall=59 success=yes exit=0 a0=0 ppid=1 pid=` + pid + ` uid=0 gid=0 euid=0 exe="/usr/bin/id" key="sentinel_exec"` + "\n" +
			`type=EXECVE msg=audit(1700000200.000:` + seq + `): argc=1 a0="id"` + "\n"
	}
	if err := os.WriteFile(path, []byte(execLine("1", "100")), 0o644); err != nil {
		t.Fatal(err)
	}
	tl := NewPersistentAuditTailer(path, state)
	tl.Poll() // 建立初始游标（末尾）
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = f.WriteString(execLine("2", "200"))
	f.Close()
	if execs, _, _, _ := tl.Poll(); len(execs) != 1 {
		t.Fatalf("轮转前应读取 1 条: %+v", execs)
	}
	tl.Commit()

	// 轮转：audit.log → audit.log.1，旧文件末尾再追加一条；新 audit.log 比旧 offset 更大。
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	f, _ = os.OpenFile(path+".1", os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = f.WriteString(execLine("3", "300"))
	f.Close()
	newContent := execLine("4", "400") + execLine("5", "500") + execLine("6", "600")
	if err := os.WriteFile(path, []byte(newContent), 0o644); err != nil {
		t.Fatal(err)
	}
	execs, _, _, err := tl.Poll()
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]bool{}
	for _, e := range execs {
		got[e.Proc.PID] = true
	}
	for _, pid := range []int{300, 400, 500, 600} {
		if !got[pid] {
			t.Fatalf("轮转后应补读旧文件尾部与新文件全部事件（缺少 pid=%d），实际 %v", pid, got)
		}
	}
	tl.Commit()
	if execs, _, _, _ := tl.Poll(); len(execs) != 0 {
		t.Fatalf("轮转补读完成后不应重复: %+v", execs)
	}
}

func TestProcStateJITAndFirstSight(t *testing.T) {
	dir := t.TempDir()
	// Java 进程：匿名可执行映射属 JIT 正常现象，首次观察不应报 BEH-024。
	addProc(t, dir, 100, 1, 0, "java", "java -jar app.jar", 20)
	writeFile(t, dir, "proc/100/status", "Name:\tjava\nPPid:\t1\nUid:\t0\t0\t0\t0\nCapEff:\t0\n")
	writeFile(t, dir, "proc/100/maps", "7f0000000000-7f0000001000 r-xp 00000000 00:00 0 \n")
	// Nginx 首次观察时已挂载 /tmp 下的可疑 .so（模拟先注入后启动 Agent）→ 应告警 BEH-023。
	addProc(t, dir, 200, 1, 33, "nginx", "nginx: worker process", 30)
	writeFile(t, dir, "proc/200/status", "Name:\tnginx\nPPid:\t1\nUid:\t33\t33\t33\t33\nCapEff:\t0\n")
	writeFile(t, dir, "proc/200/maps", "7f0000000000-7f0000001000 r-xp 00000000 00:00 0 /tmp/evil.so\n")
	root := fsutil.NewRoot(dir)
	w := NewProcStateWatcher()
	evs := w.Observe(root, "h", time.Now())
	for _, e := range evs {
		if e.Proc != nil && e.Proc.PID == 100 && e.Rule == "BEH-024" {
			t.Fatalf("Java 首次观察的 JIT 匿名可执行映射不应误报 BEH-024: %+v", e)
		}
	}
	if !hasRuleForPID(evs, 200, "BEH-023") {
		t.Fatalf("首次观察即存在的可疑 .so 应告警 BEH-023: %+v", evs)
	}
	// Java 出现 memfd 映射 → 即使 JIT 运行时也应告警。
	writeFile(t, dir, "proc/100/maps", "7f0000000000-7f0000001000 r-xp 00000000 00:00 0 \n7f0000002000-7f0000003000 r-xp 00000000 00:00 0 /memfd:evil (deleted)\n")
	evs = w.Observe(root, "h", time.Now())
	if !hasRuleForPID(evs, 100, "BEH-024") {
		t.Fatalf("JIT 进程出现 memfd 可执行映射应告警 BEH-024: %+v", evs)
	}
}

func hasRuleForPID(evs []model.BehaviorEvent, pid int, rule string) bool {
	for _, e := range evs {
		if e.Rule == rule && e.Proc != nil && e.Proc.PID == pid {
			return true
		}
	}
	return false
}

func TestIncidentOverflowKeepsActive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "incidents.json")
	opts := DefaultIncidentOptions()
	opts.MaxNodes = 2
	tr := NewIncidentTracker(path, "h1", "host1", opts)
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.Local)

	mk := func(name string, offset time.Duration) model.BehaviorEvent {
		c := &model.ContainerRef{ID: name + "id", Name: name, Runtime: "docker", Key: "docker|" + name}
		chain := []model.ProcNode{{PID: 100, Comm: "nginx"}, {PID: 101, Comm: "bash"}}
		return mkNodeEvent("BEH-001", "entry", model.Critical, chain, c, "pid=101 bash "+name, t0.Add(offset))
	}
	tr.Feed([]model.BehaviorEvent{mk("c1", 0)}, t0, true)
	tr.Feed([]model.BehaviorEvent{mk("c2", time.Minute)}, t0.Add(time.Minute), true)
	tr.Feed([]model.BehaviorEvent{mk("c3", 2*time.Minute)}, t0.Add(2*time.Minute), true)

	all := tr.List()
	if len(all) != 3 {
		t.Fatalf("达到上限后未关闭的入侵节点不得被静默删除: got %d", len(all))
	}
	if tr.Overflow() != 1 {
		t.Fatalf("应报告容量溢出 1，实际 %d", tr.Overflow())
	}

	// 关闭最旧的一个节点 → 下次 Feed 时被淘汰并归档，不丢失证据。
	oldest := all[len(all)-1] // List 按 FirstSeen 倒序
	tr.MarkClosed(oldest.IncidentID, "admin", "已处置", t0.Add(3*time.Minute))
	tr.Feed(nil, t0.Add(3*time.Minute), true)
	remaining := tr.List()
	if len(remaining) != 2 {
		t.Fatalf("关闭节点应被淘汰以释放容量: got %d", len(remaining))
	}
	for _, n := range remaining {
		if n.State == model.StateClosed {
			t.Fatalf("剩余节点应全部为未关闭活动节点: %+v", n)
		}
	}
	if tr.Overflow() != 0 {
		t.Fatalf("淘汰后不应再溢出: %d", tr.Overflow())
	}
	archive := strings.TrimSuffix(path, ".json") + "-archive.jsonl"
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatalf("被淘汰的已关闭节点应归档到独立文件: %v", err)
	}
	if !strings.Contains(string(data), oldest.IncidentID) {
		t.Fatalf("归档文件应包含被淘汰节点 %s", oldest.IncidentID)
	}
}
