// Package behavior 实现进程树采集、父子链规则与增量差异检测：
// 通过周期性读取 /proc/<pid>/{stat,status,cmdline} 构建进程快照，识别
// “Web/数据库服务进程派生 Shell/下载工具/解释器内联代码”“新进程从可写目录执行”
// “命令行命中反弹 Shell/下载执行特征”等入侵行为，本地聚合、仅异常事件上报。
package behavior

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

const (
	// DefaultMaxProcs 单轮快照最多保留的进程数（超出时保留启动时间最新的进程）。
	DefaultMaxProcs   = 2000
	maxCmdlineLen     = 300
	maxChainDepth     = 8
	maxEventsBuffer   = 512
	maxEventsPerRound = 50
)

// Proc 一个进程的快照信息（仅采集规则所需字段，避免读取 fd/mountinfo 等重字段）。
type Proc struct {
	PID       int
	PPID      int
	Comm      string
	Cmdline   string
	Exe       string
	Cwd       string
	UID       int
	StartTime uint64 // /proc/<pid>/stat 第 22 字段，用于区分 PID 复用
}

// Snapshot 某一时刻的进程快照。
type Snapshot struct {
	At    time.Time
	Procs map[int]Proc
}

// Collect 读取 /proc 构建进程快照。maxProcs<=0 时使用 DefaultMaxProcs。
func Collect(root *fsutil.Root, maxProcs int) *Snapshot {
	snap := &Snapshot{At: time.Now(), Procs: map[int]Proc{}}
	if root == nil {
		return snap
	}
	if maxProcs <= 0 {
		maxProcs = DefaultMaxProcs
	}
	entries, err := root.ReadDir("/proc")
	if err != nil {
		return snap
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if p, ok := collectProc(root, pid); ok {
			snap.Procs[pid] = p
		}
	}
	if len(snap.Procs) > maxProcs {
		// 进程数超限：保留启动时间最新的进程（新进程更可能是入侵行为）。
		list := make([]Proc, 0, len(snap.Procs))
		for _, p := range snap.Procs {
			list = append(list, p)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].StartTime != list[j].StartTime {
				return list[i].StartTime > list[j].StartTime
			}
			return list[i].PID > list[j].PID
		})
		kept := make(map[int]Proc, maxProcs)
		for _, p := range list[:maxProcs] {
			kept[p.PID] = p
		}
		snap.Procs = kept
	}
	return snap
}

func collectProc(root *fsutil.Root, pid int) (Proc, bool) {
	base := "/proc/" + strconv.Itoa(pid)
	p := Proc{PID: pid}
	got := false

	if st, err := root.ReadString(base + "/stat"); err == nil {
		if comm, ppid, start, ok := parseStat(st); ok {
			p.Comm, p.PPID, p.StartTime = comm, ppid, start
			got = true
		}
	}
	if b, err := root.ReadFile(base + "/cmdline"); err == nil && len(b) > 0 {
		cmd := strings.TrimSpace(strings.ReplaceAll(strings.TrimRight(string(b), "\x00"), "\x00", " "))
		p.Cmdline = truncate(cmd, maxCmdlineLen)
		if p.Cmdline != "" {
			got = true
		}
	}
	if lines, err := root.ReadLines(base + "/status"); err == nil {
		for _, l := range lines {
			switch {
			case strings.HasPrefix(l, "Name:") && p.Comm == "":
				p.Comm = strings.TrimSpace(strings.TrimPrefix(l, "Name:"))
				got = true
			case strings.HasPrefix(l, "PPid:") && p.PPID == 0:
				p.PPID, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l, "PPid:")))
			case strings.HasPrefix(l, "Uid:"):
				fs := strings.Fields(strings.TrimPrefix(l, "Uid:"))
				if len(fs) > 0 {
					p.UID, _ = strconv.Atoi(fs[0])
				}
			}
		}
	}
	if p.Comm == "" {
		if c, err := root.ReadString(base + "/comm"); err == nil {
			p.Comm = strings.TrimSpace(c)
			if p.Comm != "" {
				got = true
			}
		}
	}
	if target, err := os.Readlink(root.Path(base + "/exe")); err == nil {
		p.Exe = target
	}
	// cwd 仅在子进程为 Shell/下载工具/解释器时读取，控制 readlink 次数。
	if isShellOrTool(p.Comm) {
		if target, err := os.Readlink(root.Path(base + "/cwd")); err == nil {
			p.Cwd = target
		}
	}
	return p, got
}

// parseStat 解析 /proc/<pid>/stat：comm 可能包含空格与括号，以最后一个 ')' 切分。
// 返回 comm、ppid（第 4 字段）与 starttime（第 22 字段）。
func parseStat(s string) (comm string, ppid int, start uint64, ok bool) {
	lpar := strings.Index(s, "(")
	rpar := strings.LastIndex(s, ")")
	if lpar < 0 || rpar <= lpar {
		return "", 0, 0, false
	}
	comm = s[lpar+1 : rpar]
	rest := strings.Fields(s[rpar+1:])
	if len(rest) < 20 {
		return "", 0, 0, false
	}
	ppid, _ = strconv.Atoi(rest[1])
	start, _ = strconv.ParseUint(rest[19], 10, 64)
	return comm, ppid, start, true
}

// ---------------- 规则 ----------------

// Evaluate 对当前进程树做静态父子链检查（不依赖上一轮快照，供单机 scan 与首轮基线使用）。
func Evaluate(snap *Snapshot) []model.BehaviorEvent {
	if snap == nil {
		return nil
	}
	pids := make([]int, 0, len(snap.Procs))
	for pid := range snap.Procs {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	var out []model.BehaviorEvent
	for _, pid := range pids {
		p := snap.Procs[pid]
		if ev := evalChain(snap, p, snap.At); ev != nil {
			out = append(out, *ev)
		}
	}
	return out
}

// evalChain 检查父子链规则：Web/数据库服务进程派生 Shell、下载/网络工具、解释器内联代码。
func evalChain(snap *Snapshot, p Proc, now time.Time) *model.BehaviorEvent {
	if snap == nil || p.Comm == "" || p.PPID <= 0 || p.PPID == p.PID {
		return nil
	}
	parent, ok := snap.Procs[p.PPID]
	if !ok {
		return nil
	}
	if strings.EqualFold(parent.Comm, p.Comm) {
		return nil
	}
	webParent := matchProc(webServiceProcs, parent.Comm)
	dbParent := matchProc(dbServiceProcs, parent.Comm)
	if !webParent && !dbParent {
		return nil
	}
	svc := "Web 服务"
	if !webParent {
		svc = "数据库服务"
	}

	chain := buildChain(snap, p)
	base := model.BehaviorEvent{
		Time:  now,
		Chain: chain,
	}

	switch {
	case matchProc(shellProcs, p.Comm):
		ev := base
		ev.Rule = "BEH-001"
		ev.Title = svc + "进程派生 Shell 子进程"
		ev.Severity = model.High
		if webParent {
			ev.Severity = model.Critical
		}
		ev.MITRE = "T1059.004"
		ev.Target = fmt.Sprintf("pid=%d %s（父进程 %s pid=%d）", p.PID, p.Comm, parent.Comm, parent.PID)
		ev.Detail = chainDetail(parent, p, "父进程正常不应启动 Shell；常见于命令注入 / 接口 RCE / 反序列化利用后执行系统命令")
		ev.Advice = "核对该子进程是否为业务所需；非预期时立即隔离主机，排查 Web/API 访问日志与请求来源，保留进程命令行、父进程与网络连接现场"
		return &ev

	case matchProc(netToolProcs, p.Comm):
		ev := base
		ev.Rule = "BEH-002"
		ev.Title = svc + "进程派生下载/网络工具"
		ev.Severity = model.High
		ev.MITRE = "T1105"
		ev.Target = fmt.Sprintf("pid=%d %s（父进程 %s pid=%d）", p.PID, p.Comm, parent.Comm, parent.PID)
		ev.Detail = chainDetail(parent, p, "服务进程派生 curl/wget/nc 等工具，常见于下载恶意载荷或反弹 Shell")
		ev.Advice = "确认该工具调用的目的与目标地址；非预期时立即阻断出站连接并排查 Web 访问日志"
		return &ev

	case matchProc(interpreterProcs, p.Comm) && hasInlineCode(p.Cmdline):
		ev := base
		ev.Rule = "BEH-003"
		ev.Title = svc + "进程派生解释器执行内联代码"
		ev.Severity = model.High
		ev.MITRE = "T1059"
		ev.Target = fmt.Sprintf("pid=%d %s（父进程 %s pid=%d）", p.PID, p.Comm, parent.Comm, parent.PID)
		ev.Detail = chainDetail(parent, p, "服务进程派生解释器并传入 -c/-e 内联代码，常见于 Web 漏洞利用")
		ev.Advice = "确认该内联代码内容与来源；非预期时立即隔离主机并排查对应接口的访问日志"
		return &ev
	}
	return nil
}

// evalNewProc 检查新出现进程的规则：可疑命令行、可写/临时目录执行、可执行文件已删除。
func evalNewProc(snap *Snapshot, p Proc, now time.Time) *model.BehaviorEvent {
	base := model.BehaviorEvent{Time: now, Chain: buildChain(snap, p)}
	target := fmt.Sprintf("pid=%d %s", p.PID, p.Comm)

	// 1) 命令行命中可疑特征（反弹 Shell、下载执行、清历史等）。
	if hits, critical := MatchCmdline(p.Cmdline); len(hits) > 0 {
		ev := base
		ev.Rule = "BEH-006"
		ev.Title = "新进程命令行命中可疑特征（" + strings.Join(hits, "、") + "）"
		ev.Severity = model.High
		ev.MITRE = "T1059"
		if critical {
			ev.Severity = model.Critical
			ev.MITRE = "T1059.004"
		}
		ev.Target = target
		ev.Detail = procDetail(p)
		ev.Advice = "确认该命令来源；非预期时立即终止进程、隔离主机，并排查父进程（Web/API 服务）访问日志"
		return &ev
	}

	exe := strings.TrimSuffix(p.Exe, " (deleted)")
	deleted := strings.HasSuffix(p.Exe, " (deleted)")

	// 2) 从可写/临时目录执行。
	if exe != "" && inWritableDir(exe) {
		ev := base
		ev.Rule = "BEH-004"
		ev.Title = "新进程从可写/临时目录执行"
		ev.Severity = model.High
		ev.MITRE = "T1036"
		ev.Target = target
		ev.Detail = procDetail(p)
		if deleted {
			ev.Detail += "；可执行文件已被删除（疑似无文件落地/内存马）"
		}
		ev.Advice = "确认该程序来源与写入者；非预期时保留样本、终止进程并排查写入该目录的进程与 Web 日志"
		return &ev
	}

	// 3) 可执行文件已被删除（无文件落地/内存马常见特征）。
	if deleted {
		ev := base
		ev.Rule = "BEH-005"
		ev.Title = "新进程可执行文件已被删除（疑似无文件落地）"
		ev.Severity = model.High
		ev.MITRE = "T1070.004"
		ev.Target = target
		ev.Detail = procDetail(p)
		ev.Advice = "立即导出 /proc/<pid>/exe 与内存现场（如条件允许），确认父进程与启动来源后隔离主机"
		return &ev
	}
	return nil
}

func chainDetail(parent, p Proc, note string) string {
	s := fmt.Sprintf("父进程 %s(pid=%d, uid=%d) → 子进程 %s(pid=%d, uid=%d)",
		parent.Comm, parent.PID, parent.UID, p.Comm, p.PID, p.UID)
	if p.Cmdline != "" {
		s += "；命令行: " + p.Cmdline
	}
	if p.Exe != "" {
		s += "；exe=" + p.Exe
	}
	if p.Cwd != "" {
		s += "；cwd=" + p.Cwd
	}
	if note != "" {
		s += "；" + note
	}
	return s
}

func procDetail(p Proc) string {
	parts := []string{fmt.Sprintf("uid=%d", p.UID)}
	if p.Cmdline != "" {
		parts = append(parts, "命令行: "+p.Cmdline)
	}
	if p.Exe != "" {
		parts = append(parts, "exe="+p.Exe)
	}
	if p.Cwd != "" {
		parts = append(parts, "cwd="+p.Cwd)
	}
	if p.PPID > 0 {
		parts = append(parts, fmt.Sprintf("ppid=%d", p.PPID))
	}
	return strings.Join(parts, "；")
}

func buildChain(snap *Snapshot, p Proc) []model.ProcNode {
	var chain []model.ProcNode
	seen := map[int]bool{}
	cur := p
	for depth := 0; depth < maxChainDepth; depth++ {
		chain = append(chain, model.ProcNode{
			PID: cur.PID, PPID: cur.PPID, Comm: cur.Comm,
			Cmdline: truncate(cur.Cmdline, 160), Exe: cur.Exe, UID: cur.UID,
		})
		if cur.PPID <= 0 || cur.PPID == cur.PID || seen[cur.PID] {
			break
		}
		seen[cur.PID] = true
		parent, ok := snap.Procs[cur.PPID]
		if !ok {
			break
		}
		cur = parent
	}
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return chain
}

// SnapshotEvents 对当前进程树执行一次静态父子链检查，并返回进程数（用于 --once 单次采集）。
func SnapshotEvents(root *fsutil.Root) (events []model.BehaviorEvent, procCount int) {
	snap := Collect(root, 0)
	if snap == nil || len(snap.Procs) == 0 {
		return nil, 0
	}
	return Evaluate(snap), len(snap.Procs)
}

// ---------------- 增量引擎 ----------------

type procKey struct {
	pid   int
	start uint64
}

// Engine 维护上一轮进程快照，差分出新进程并应用规则；事件在内存中缓存，
// 由 Agent 在下次上报时 Drain 取走（仅异常事件，正常进程不上报）。
type Engine struct {
	mu        sync.Mutex
	prev      map[procKey]struct{}
	events    []model.BehaviorEvent
	procCount int
	maxProcs  int
}

// NewEngine 创建增量引擎；首轮 Observe 仅建立基线，不产生事件。
func NewEngine() *Engine {
	return &Engine{maxProcs: DefaultMaxProcs}
}

// Observe 采集一轮快照并与上一轮差分，返回本轮新产生的事件。
func (e *Engine) Observe(root *fsutil.Root, now time.Time) []model.BehaviorEvent {
	snap := Collect(root, e.maxProcs)
	if now.IsZero() {
		now = time.Now()
	}
	snap.At = now

	e.mu.Lock()
	defer e.mu.Unlock()
	e.procCount = len(snap.Procs)

	cur := make(map[procKey]struct{}, len(snap.Procs))
	for _, p := range snap.Procs {
		cur[procKey{p.PID, p.StartTime}] = struct{}{}
	}
	if e.prev == nil { // 首轮：只建基线，避免 Agent 启动时告警风暴
		e.prev = cur
		return nil
	}

	var fresh []Proc
	for pid, p := range snap.Procs {
		if _, ok := e.prev[procKey{pid, p.StartTime}]; !ok {
			fresh = append(fresh, p)
		}
	}
	e.prev = cur
	if len(fresh) == 0 {
		return nil
	}
	sort.Slice(fresh, func(i, j int) bool {
		if fresh[i].StartTime != fresh[j].StartTime {
			return fresh[i].StartTime < fresh[j].StartTime
		}
		return fresh[i].PID < fresh[j].PID
	})

	var out []model.BehaviorEvent
	for _, p := range fresh {
		var ev *model.BehaviorEvent
		if ce := evalChain(snap, p, now); ce != nil {
			ev = ce
		} else if ne := evalNewProc(snap, p, now); ne != nil {
			ev = ne
		}
		if ev == nil {
			continue
		}
		out = append(out, *ev)
		if len(out) >= maxEventsPerRound {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	e.events = append(e.events, out...)
	if len(e.events) > maxEventsBuffer {
		e.events = e.events[len(e.events)-maxEventsBuffer:]
	}
	return out
}

// Drain 取走自上次 Drain 以来缓存的事件（并清空缓存）。
func (e *Engine) Drain() []model.BehaviorEvent {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.events) == 0 {
		return nil
	}
	out := make([]model.BehaviorEvent, len(e.events))
	copy(out, e.events)
	e.events = nil
	return out
}

// ProcCount 返回最近一轮快照的进程数。
func (e *Engine) ProcCount() int {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.procCount
}

// ---------------- 辅助 ----------------

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func isShellOrTool(comm string) bool {
	return matchProc(shellProcs, comm) || matchProc(netToolProcs, comm) || matchProc(interpreterProcs, comm)
}

// matchProc 匹配进程名集合，兼容 "nginx: worker process"、"php-fpm: pool www" 这类带角色的 comm。
func matchProc(set map[string]bool, comm string) bool {
	c := strings.ToLower(strings.TrimSpace(comm))
	if c == "" {
		return false
	}
	if set[c] {
		return true
	}
	base := c
	if i := strings.IndexAny(c, ": "); i > 0 {
		base = c[:i]
	}
	if set[base] {
		return true
	}
	if i := strings.LastIndex(base, "/"); i >= 0 && set[base[i+1:]] {
		return true
	}
	return false
}

func hasInlineCode(cmd string) bool {
	c := " " + strings.ToLower(cmd) + " "
	for _, flag := range []string{" -c ", " -e ", " -r ", " --eval "} {
		if strings.Contains(c, flag) {
			return true
		}
	}
	return false
}

var writableDirs = []string{"/tmp", "/var/tmp", "/dev/shm", "/run", "/var/run", "/dev"}

func inWritableDir(path string) bool {
	for _, d := range writableDirs {
		if path == d || strings.HasPrefix(path, d+"/") {
			return true
		}
	}
	return false
}

var (
	// Web 服务进程（正常情况下不应直接派生 Shell / 下载工具）。
	webServiceProcs = map[string]bool{
		"nginx": true, "openresty": true, "httpd": true, "apache2": true, "apache": true,
		"lighttpd": true, "caddy": true, "haproxy": true, "envoy": true, "traefik": true,
		"php-fpm": true, "php": true, "node": true, "java": true, "tomcat": true,
		"gunicorn": true, "uwsgi": true, "uvicorn": true, "puma": true, "unicorn": true,
		"dotnet": true,
	}
	// 数据库/缓存服务进程（被利用后常通过 UDF、扩展或计划任务执行命令）。
	dbServiceProcs = map[string]bool{
		"mysqld": true, "mariadbd": true, "mysqld_safe": true, "postgres": true, "postgresql": true,
		"mongod": true, "redis-server": true, "tidb-server": true, "tikv-server": true,
		"pd-server": true, "tiflash": true, "clickhouse-server": true, "elasticsearch": true,
	}
	shellProcs = map[string]bool{
		"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true,
		"busybox": true, "csh": true, "tcsh": true, "fish": true,
	}
	netToolProcs = map[string]bool{
		"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "socat": true,
		"tftp": true, "ftp": true, "scp": true, "sftp": true, "ssh": true,
	}
	interpreterProcs = map[string]bool{
		"python": true, "python2": true, "python3": true, "perl": true, "ruby": true,
		"php": true, "lua": true, "tclsh": true,
	}
)
