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

	"mtime.com/linux_Sentinel_Sec/internal/containers"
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
	// graveyardTTL 已退出进程的父链信息保留时长（用于父进程先退出时还原调用链）。
	graveyardTTL = 5 * time.Minute
	// graveyardMax 墓碑表上限。
	graveyardMax = 5000
)

// Proc 一个进程的快照信息（仅采集规则所需字段，避免读取 fd/mountinfo 等重字段）。
type Proc struct {
	PID       int
	PPID      int
	PGID      int
	SessionID int
	Comm      string
	Cmdline   string
	Exe       string
	Cwd       string
	UID       int
	EUID      int
	StartTime uint64 // /proc/<pid>/stat 第 22 字段，用于区分 PID 复用
	// IdentityIncomplete 表示无法确认 StartTime（如 audit 事件中进程已退出），不参与按身份的跨源合并。
	IdentityIncomplete bool
	// Container 所属容器（宿主机上的容器进程才有值，由 Engine/快照补充解析）。
	Container *model.ContainerRef
}

// Snapshot 某一时刻的进程快照。
type Snapshot struct {
	At    time.Time
	Procs map[int]Proc
}

// Collect 读取 /proc 构建进程快照。maxProcs<=0 时使用 DefaultMaxProcs。
func Collect(root *fsutil.Root, maxProcs int) *Snapshot {
	return CollectWithBudget(root, maxProcs, nil)
}

// CollectWithBudget 在时间与条目预算内读取 /proc 构建进程快照。
// 达到预算时立即停止，避免进程数暴涨拖慢宿主机；扫描结果按 StartTime 保留最新进程。
func CollectWithBudget(root *fsutil.Root, maxProcs int, budget *ScanBudget) *Snapshot {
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
		if !budget.Allow() {
			break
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
		if comm, ppid, pgid, sid, start, ok := parseStatFields(st); ok {
			p.Comm, p.PPID, p.PGID, p.SessionID, p.StartTime = comm, ppid, pgid, sid, start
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
				if len(fs) > 1 {
					p.EUID, _ = strconv.Atoi(fs[1])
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
	comm, ppid, _, _, start, ok = parseStatFields(s)
	return
}

// parseStatFields 解析 comm、ppid、pgid（第 5 字段）、session（第 6 字段）与 starttime（第 22 字段）。
func parseStatFields(s string) (comm string, ppid, pgid, session int, start uint64, ok bool) {
	lpar := strings.Index(s, "(")
	rpar := strings.LastIndex(s, ")")
	if lpar < 0 || rpar <= lpar {
		return "", 0, 0, 0, 0, false
	}
	comm = s[lpar+1 : rpar]
	rest := strings.Fields(s[rpar+1:])
	if len(rest) < 20 {
		return "", 0, 0, 0, 0, false
	}
	ppid, _ = strconv.Atoi(rest[1])
	pgid, _ = strconv.Atoi(rest[2])
	session, _ = strconv.Atoi(rest[3])
	start, _ = strconv.ParseUint(rest[19], 10, 64)
	return comm, ppid, pgid, session, start, true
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
	return evalChainWithGrave(snap, p, now, nil)
}

// evalChainWithGrave 同 evalChain，父进程已退出时可从墓碑表还原父链与入口判定。
func evalChainWithGrave(snap *Snapshot, p Proc, now time.Time, grave map[int]graveEntry) *model.BehaviorEvent {
	ev := evalChainCore(snap, p, now, grave)
	if ev != nil {
		containerize(ev, p)
	}
	return ev
}

func containerize(ev *model.BehaviorEvent, p Proc) {
	if ev == nil || p.Container == nil {
		return
	}
	switch ev.Rule {
	case "BEH-001", "BEH-002", "BEH-003":
		ev.Pattern = ev.Rule
		ev.Rule = "BEH-012"
		ev.Title = "容器内" + ev.Title
		ev.Container = p.Container
	}
}

func evalChainCore(snap *Snapshot, p Proc, now time.Time, grave map[int]graveEntry) *model.BehaviorEvent {
	if snap == nil || p.Comm == "" || p.PPID <= 0 || p.PPID == p.PID {
		return nil
	}
	parent, ok := lookupParent(snap, p.PPID, grave)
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

	chain := buildChainWithGrave(snap, p, grave)
	base := model.BehaviorEvent{
		Time:      now,
		Chain:     chain,
		Container: p.Container,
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

func lookupParent(snap *Snapshot, ppid int, grave map[int]graveEntry) (Proc, bool) {
	if snap != nil {
		if p, ok := snap.Procs[ppid]; ok {
			return p, true
		}
	}
	if grave != nil {
		if g, ok := grave[ppid]; ok {
			return g.proc, true
		}
	}
	return Proc{}, false
}

// evalNewProc 检查新出现进程的规则：可疑命令行、可写/临时目录执行、可执行文件已删除。
func evalNewProc(snap *Snapshot, p Proc, now time.Time) *model.BehaviorEvent {
	return evalNewProcWithGrave(snap, p, now, nil)
}

func evalNewProcWithGrave(snap *Snapshot, p Proc, now time.Time, grave map[int]graveEntry) *model.BehaviorEvent {
	base := model.BehaviorEvent{Time: now, Chain: buildChainWithGrave(snap, p, grave)}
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

	// 1.5) 容器逃逸特征（nsenter/unshare/mount/sysrq-trigger/docker.sock 等）。
	if hit, ok := MatchEscape(p.Cmdline); ok {
		ev := base
		ev.Rule = "BEH-018"
		ev.Title = "容器逃逸行为（" + hit + "）"
		ev.Severity = model.Critical
		ev.MITRE = "T1611"
		ev.Target = target
		ev.Detail = procDetail(p) + "；命中逃逸特征: " + hit
		ev.Advice = "立即隔离容器并抓取进程现场；核查容器特权/挂载配置与宿主机日志，轮换宿主机凭据"
		return &ev
	}

	// 1.6) 隧道/代理工具特征（chisel/frp/ngrok/ssh -D/-R/-L 等）。
	if hit, ok := MatchTunnel(p.Cmdline); ok {
		ev := base
		ev.Rule = "BEH-019"
		ev.Title = "隧道/代理工具（" + hit + "）"
		ev.Severity = model.High
		ev.MITRE = "T1572"
		ev.Target = target
		ev.Detail = procDetail(p) + "；命中隧道特征: " + hit
		ev.Advice = "确认是否为运维隧道；非预期时立即阻断出站连接并排查来源进程与登录记录"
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
	return buildChainWithGrave(snap, p, nil)
}

func buildChainWithGrave(snap *Snapshot, p Proc, grave map[int]graveEntry) []model.ProcNode {
	var chain []model.ProcNode
	seen := map[int]bool{}
	cur := p
	for depth := 0; depth < maxChainDepth; depth++ {
		// 仅已确认 StartTime 的进程写入链身份；未确认时保持 0，避免与 PID 复用后的进程误合并。
		startTime := cur.StartTime
		if cur.IdentityIncomplete {
			startTime = 0
		}
		chain = append(chain, model.ProcNode{
			PID: cur.PID, PPID: cur.PPID, Comm: cur.Comm,
			Cmdline: truncate(cur.Cmdline, 160), Exe: cur.Exe, UID: cur.UID,
			StartTime: startTime,
		})
		if cur.PPID <= 0 || cur.PPID == cur.PID || seen[cur.PID] {
			break
		}
		seen[cur.PID] = true
		parent, ok := lookupParent(snap, cur.PPID, grave)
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
// 会为宿主机上的容器进程补充容器归属。
func SnapshotEvents(root *fsutil.Root) (events []model.BehaviorEvent, procCount int) {
	snap := CollectWithBudget(root, 0, NewScanBudget(DefaultScanBudget, DefaultMaxProcs))
	if snap == nil || len(snap.Procs) == 0 {
		return nil, 0
	}
	enrichContainerWithBudget(root, snap, nil, NewScanBudget(DefaultScanBudget, len(snap.Procs)))
	evs := Evaluate(snap)
	for i := range evs {
		attachContext(&evs[i], "", nil)
	}
	return evs, len(snap.Procs)
}

// enrichContainer 为快照中的容器进程补充容器归属（读 /proc/<pid>/cgroup）。
func enrichContainer(root *fsutil.Root, snap *Snapshot) {
	enrichContainerWithBudget(root, snap, nil, nil)
}

// enrichContainerWithBudget 在预算内补充容器归属。
// 以 cgroup 内容为键缓存 ContainerRef，避免同一容器的每个进程重复读取
// /proc/<pid>/root/etc/hostname（宿主机上最昂贵的 readlink 之一）。
func enrichContainerWithBudget(root *fsutil.Root, snap *Snapshot, cache map[string]*model.ContainerRef, budget *ScanBudget) {
	if root == nil || snap == nil {
		return
	}
	if cache == nil {
		cache = map[string]*model.ContainerRef{}
	}
	for pid, p := range snap.Procs {
		if !budget.Allow() {
			break
		}
		cg, err := root.ReadString("/proc/" + strconv.Itoa(pid) + "/cgroup")
		if err != nil || cg == "" {
			continue
		}
		ref, ok := cache[cg]
		if !ok {
			ref = containers.ResolveContainerFromCgroup(root, pid, cg)
			cache[cg] = ref
		}
		if ref != nil {
			p.Container = ref
			snap.Procs[pid] = p
		}
	}
}

// ---------------- 增量引擎 ----------------

type procKey struct {
	pid   int
	start uint64
}

// graveEntry 已退出进程的墓碑记录（父链还原用）。
type graveEntry struct {
	proc Proc
	at   time.Time
}

// Engine 维护上一轮进程快照，差分出新进程并应用规则；事件在内存中缓存，
// 由 Agent 在下次上报时 Drain 取走（仅异常事件，正常进程不上报）。
type Engine struct {
	mu          sync.Mutex
	hostID      string
	prev        map[procKey]Proc
	grave       map[int]graveEntry
	events      []model.BehaviorEvent
	procCount   int
	maxProcs    int
	lastScanDur time.Duration
	lastTrunc   bool
}

// NewEngine 创建增量引擎；首轮 Observe 仅建立基线，不产生事件。
func NewEngine() *Engine { return NewEngineWithHost("") }

// NewEngineWithHost 创建带主机身份的增量引擎（事件 ProcessKey 会带 HostID）。
func NewEngineWithHost(hostID string) *Engine {
	return &Engine{hostID: hostID, maxProcs: DefaultMaxProcs, grave: map[int]graveEntry{}}
}

// Observe 采集一轮快照并与上一轮差分，返回本轮新产生的事件。
func (e *Engine) Observe(root *fsutil.Root, now time.Time) []model.BehaviorEvent {
	return e.ObserveWithBudget(root, now, nil)
}

// ObserveWithBudget 在扫描预算内采集一轮快照并差分。
// 预算触顶时只基于已采集的进程子集做判断，避免采集器拖慢宿主机。
func (e *Engine) ObserveWithBudget(root *fsutil.Root, now time.Time, budget *ScanBudget) []model.BehaviorEvent {
	t0 := time.Now()
	snap := CollectWithBudget(root, e.maxProcs, budget)
	if now.IsZero() {
		now = time.Now()
	}
	snap.At = now
	enrichContainerWithBudget(root, snap, nil, NewScanBudgetWithDeadline(t0.Add(DefaultScanBudget), len(snap.Procs)))

	e.mu.Lock()
	defer e.mu.Unlock()
	e.procCount = len(snap.Procs)
	e.lastScanDur = time.Since(t0)
	e.lastTrunc = budget.Truncated()
	if e.grave == nil {
		e.grave = map[int]graveEntry{}
	}

	cur := make(map[procKey]Proc, len(snap.Procs))
	for pid, p := range snap.Procs {
		cur[procKey{pid, p.StartTime}] = p
	}
	if e.prev == nil { // 首轮：只建基线，避免 Agent 启动时告警风暴
		e.prev = cur
		return nil
	}

	// 墓碑：上一轮存在、本轮消失的进程保留一段时间，用于父进程先退出时还原调用链。
	for k, p := range e.prev {
		if _, ok := cur[k]; !ok {
			e.grave[p.PID] = graveEntry{proc: p, at: now}
		}
	}
	for pid, g := range e.grave {
		if now.Sub(g.at) > graveyardTTL {
			delete(e.grave, pid)
		}
	}
	if len(e.grave) > graveyardMax {
		// 超限：按时间淘汰最旧的一半。
		type pair struct {
			pid int
			at  time.Time
		}
		list := make([]pair, 0, len(e.grave))
		for pid, g := range e.grave {
			list = append(list, pair{pid, g.at})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].at.Before(list[j].at) })
		for _, x := range list[:len(list)-graveyardMax/2] {
			delete(e.grave, x.pid)
		}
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
		if ce := evalChainWithGrave(snap, p, now, e.grave); ce != nil {
			ev = ce
		} else if ne := evalNewProcWithGrave(snap, p, now, e.grave); ne != nil {
			ev = ne
		}
		if ev == nil {
			continue
		}
		attachContext(ev, e.hostID, &p)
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

// ScanStats 返回最近一轮快照扫描耗时与是否因预算提前结束。
func (e *Engine) ScanStats() (duration time.Duration, count int, truncated bool) {
	if e == nil {
		return 0, 0, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastScanDur, e.procCount, e.lastTrunc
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
