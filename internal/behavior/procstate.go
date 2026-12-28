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

// 服务进程自身行为监测：两阶段扫描（轻量识别 → 按需深检），
// 与上一次快照 diff，发现异常动态库/模块加载、可执行匿名内存映射（内存马）、身份变化、
// 写模式打开敏感文件等"不产生子进程"的自身异常行为。

const (
	procStateMaxFDs      = 512
	procStateMaxMapsSize = 1 << 20
	procStateMaxProcs    = 64 // 单轮最多深检的服务进程数；未覆盖进程保留旧基线，通过轮转保证最终覆盖
	procStatePerProcMax  = 100 * time.Millisecond
)

// ProcScanResult 单轮深度扫描结果与完整性标记。
// 只有 Complete=true 时才允许清理未观察到的历史基线。
type ProcScanResult struct {
	States    map[string]*model.ProcState
	Complete  bool
	Truncated bool
	Scanned   int
	Attempted int
	TimedOut  int
}

// ProcStateWatcher 维护服务进程自身状态快照，diff 产生行为事件。
type ProcStateWatcher struct {
	mu      sync.Mutex
	prev    map[string]*model.ProcState // ProcessKey.Key() -> 上次快照
	skipped int64                       // 因资源压力/预算跳过或未深检的进程次数
	cursor  int                         // 服务进程轮转起点，避免高 PID 服务进程长期饿死
	lastRes ProcScanResult
}

// NewProcStateWatcher 创建服务进程自身状态监测器。
func NewProcStateWatcher() *ProcStateWatcher {
	return &ProcStateWatcher{prev: map[string]*model.ProcState{}}
}

// Observe 采集一轮服务进程状态并 diff，返回产生的事件。
func (w *ProcStateWatcher) Observe(root *fsutil.Root, hostID string, now time.Time) []model.BehaviorEvent {
	return w.ObserveWithBudget(root, hostID, now, nil, true)
}

// ObserveWithBudget 在预算内执行服务进程自身状态深检。
// deep=false 表示资源压力/严重压力下暂停 maps/fd/fdinfo 检查：保留原有基线不清空，
// 避免恢复深检时把已有映射误判为新增，同时明确累计跳过次数供监控降级展示。
func (w *ProcStateWatcher) ObserveWithBudget(root *fsutil.Root, hostID string, now time.Time, budget *ScanBudget, deep bool) []model.BehaviorEvent {
	if w == nil || root == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.prev == nil {
		w.prev = map[string]*model.ProcState{}
	}
	if !deep {
		w.skipped += int64(len(w.prev))
		w.lastRes = ProcScanResult{Complete: false, Truncated: true}
		return nil
	}
	result := collectProcStates(root, now, budget, w.cursor)
	w.lastRes = result
	// 按本轮实际尝试的服务进程数推进轮转起点；即使全部深检超时也不停在同一批进程上。
	w.cursor = nextCursor(w.cursor, result.Attempted)
	if !result.Complete {
		// 未覆盖的进程 = 尝试过但超时未产出状态的进程 + 因预算/上限未尝试的进程。
		w.skipped += int64(procStateMaxProcs - result.Attempted + result.TimedOut)
	}

	var out []model.BehaviorEvent
	seen := map[string]bool{}
	for key, st := range result.States {
		seen[key] = true
		old, had := w.prev[key]
		w.prev[key] = st
		var oldState *model.ProcState
		if had {
			oldState = old
		}
		out = append(out, evaluateProcState(st, oldState, !had, hostID, now)...)
	}
	// 只有本轮完整扫描成功，才允许清理未出现的进程基线；
	// 预算/数量截断时保留未检查进程的旧基线，避免误判为退出后下轮重新“首次观察”。
	if result.Complete {
		for key := range w.prev {
			if !seen[key] {
				delete(w.prev, key)
			}
		}
	}
	return out
}

// ScanResult 返回最近一轮深度扫描的完整性与覆盖信息。
func (w *ProcStateWatcher) ScanResult() ProcScanResult {
	if w == nil {
		return ProcScanResult{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastRes
}

// Skipped 返回累计因压力/预算未执行的深度检查次数。
func (w *ProcStateWatcher) Skipped() int64 {
	if w == nil {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.skipped
}

func nextCursor(cur, scanned int) int {
	if scanned <= 0 {
		return cur
	}
	return cur + scanned
}

// evaluateProcState 对比服务进程状态并产出事件。
// first=true 表示首次观察：不再无条件信任为基线——敏感目录下的 .so/插件、写模式打开敏感文件、
// 可执行匿名映射（非 JIT 运行时）在首次观察时同样告警，避免"先注入后启动 Agent"的盲区。
func evaluateProcState(st *model.ProcState, old *model.ProcState, first bool, hostID string, now time.Time) []model.BehaviorEvent {
	var out []model.BehaviorEvent
	var prevMaps, prevAnon, prevOpen map[string]bool
	if old != nil {
		prevMaps = toSet(old.MappedFiles)
		prevAnon = toSet(old.AnonExec)
		prevOpen = toSet(old.OpenWrite)
	}
	suffix := ""
	if first {
		suffix = "（首次观察即发现可疑状态，非运行期新增）"
	}
	if !first && (old.UID != st.UID || old.EUID != st.EUID || old.CapEff != st.CapEff) {
		out = append(out, selfEvent("BEH-025", st, hostID, now,
			"服务进程身份/权限运行期发生变化",
			fmt.Sprintf("uid %d→%d, euid %d→%d, capEff %s→%s", old.UID, st.UID, old.EUID, st.EUID, old.CapEff, st.CapEff), "T1068"))
	}
	jit := isJITRuntime(st.Comm, st.Exe)
	for _, m := range st.MappedFiles {
		if prevMaps[m] || !isSuspiciousLibPath(m) {
			continue
		}
		if isDBServer(st.Comm) && isDBPluginPath(m) {
			out = append(out, selfEvent("BEH-026", st, hostID, now,
				"数据库/缓存进程加载异常模块（UDF/插件/模块）",
				"新增加载模块: "+m+suffix, "T1505"))
		} else {
			out = append(out, selfEvent("BEH-023", st, hostID, now,
				"服务进程加载异常动态库/模块",
				"新增动态库: "+m+suffix, "T1574"))
		}
	}
	var newAnon []string
	for _, a := range st.AnonExec {
		if prevAnon[a] {
			continue
		}
		// Java/V8/PHP 等 JIT 运行时存在合法的匿名可执行内存；仅对 memfd 特征或非 JIT 进程告警。
		if isMemfdMapping(a) || !jit {
			newAnon = append(newAnon, a)
		}
	}
	if len(newAnon) > 0 {
		out = append(out, selfEvent("BEH-024", st, hostID, now,
			"服务进程新增可执行匿名内存映射（疑似内存马/无文件加载）",
			"新增可执行匿名映射: "+strings.Join(newAnon, ", ")+suffix, "T1027"))
	}
	for _, f := range st.OpenWrite {
		if prevOpen[f] || classifyPath(f) == "" {
			continue
		}
		out = append(out, selfEvent("BEH-021", st, hostID, now,
			"服务进程写模式打开敏感文件",
			"以写模式打开: "+f+suffix, "T1098"))
	}
	return out
}

// jitRuntimes 合法使用匿名可执行内存（JIT）的运行时进程名。
var jitRuntimes = map[string]bool{
	"java": true, "javaw": true, "node": true, "nodejs": true, "dotnet": true, "mono": true,
	"v8": true, "d8": true, "chromium": true, "chrome": true, "electron": true,
	"php": true, "php-fpm": true, "luajit": true, "pypy": true, "pypy3": true,
	"ruby": true, "deno": true, "bun": true, "beam.smp": true, "julia": true,
}

// isJITRuntime 判断进程是否为 JIT 运行时（Java/V8/PHP/Ruby 等）。
func isJITRuntime(comm, exe string) bool {
	c := normalizeComm(comm)
	if jitRuntimes[c] {
		return true
	}
	// php8.x / php-fpm8.x / java 路径等前缀匹配
	for _, p := range []string{"php", "java", "node", "pypy"} {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	l := strings.ToLower(exe)
	for _, kw := range []string{"/jvm/", "/java", "/node", "/php", "/dotnet", "/luajit", "/pypy"} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}

func isMemfdMapping(s string) bool {
	return strings.Contains(strings.ToLower(s), "memfd:")
}

func selfEvent(rule string, st *model.ProcState, hostID string, now time.Time, title, detail, mitre string) model.BehaviorEvent {
	proc := st.Proc
	e := model.BehaviorEvent{
		Time:      now,
		Rule:      rule,
		Severity:  severityForRule(rule),
		Title:     title,
		Target:    fmt.Sprintf("pid=%d %s", proc.PID, st.Comm),
		Detail:    detail,
		Advice:    "确认该变化是否由合法发布/运维操作引起；非预期时立即隔离主机并保留进程内存与模块样本",
		MITRE:     mitre,
		Container: st.Container,
		Proc:      &proc,
		Comm:      st.Comm,
		Source:    "proc-state",
		Evidence: []model.Evidence{
			{Kind: "identity", Value: fmt.Sprintf("uid=%d euid=%d exe=%s", st.UID, st.EUID, st.Exe)},
		},
	}
	attachContext(&e, hostID, nil)
	return e
}

func severityForRule(rule string) model.Severity {
	switch rule {
	case "BEH-024", "BEH-026", "BEH-027", "BEH-014", "BEH-018":
		return model.Critical
	case "BEH-021", "BEH-022", "BEH-023", "BEH-028", "BEH-030":
		return model.High
	default:
		return model.Medium
	}
}

// collectProcStates 两阶段扫描：
// ① 轻量识别所有 PID 的 comm/stat，筛选服务角色（普通进程不消耗深度预算）；
// ② 仅对服务角色按轮转起点执行深度检查，分阶段检查截止时间并限制单进程耗时。
func collectProcStates(root *fsutil.Root, now time.Time, budget *ScanBudget, cursor int) ProcScanResult {
	res := ProcScanResult{States: map[string]*model.ProcState{}, Complete: true}
	entries, err := root.ReadDir("/proc")
	if err != nil {
		return res
	}
	var pids []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)

	// 阶段一：轻量识别服务角色（只读 comm/stat，不读 maps/fd/fdinfo）。
	// 使用独立条目上限，避免普通进程耗尽深度检查预算；时间上限仍与总预算共享。
	lightBudget := NewScanBudgetWithDeadline(budget.Deadline(), 20000)
	type candidate struct {
		pid   int
		comm  string
		start uint64
	}
	var services []candidate
	for _, pid := range pids {
		if !lightBudget.Allow() {
			res.Complete = false
			res.Truncated = true
			break
		}
		comm, start, ok := readProcIdentityBrief(root, pid)
		if !ok || !IsServiceProc(comm) {
			continue
		}
		services = append(services, candidate{pid: pid, comm: comm, start: start})
	}
	if len(services) == 0 {
		return res
	}
	sort.Slice(services, func(i, j int) bool { return services[i].pid < services[j].pid })

	// 阶段二：轮转起点 + 独立深度预算，保证高 PID 服务进程最终都能被检查。
	start := cursor % len(services)
	if start < 0 {
		start = 0
	}
	checked := 0
	for i := 0; i < len(services); i++ {
		c := services[(start+i)%len(services)]
		if !budget.Allow() || len(res.States) >= procStateMaxProcs {
			res.Complete = false
			res.Truncated = true
			break
		}
		// 单进程独立最大耗时，避免一个异常慢的 procfs 读取耗尽整轮预算；
		// 无总预算（离线/测试）时不额外施加单进程截止时间。
		var perProc *ScanBudget
		if dl := budget.Deadline(); !dl.IsZero() {
			perProc = NewScanBudgetWithDeadline(earlier(dl, time.Now().Add(procStatePerProcMax)), 0)
		}
		res.Attempted++
		st, ok, timedOut := collectProcState(root, c.pid, c.comm, c.start, now, perProc)
		if timedOut {
			res.TimedOut++
			res.Complete = false
			res.Truncated = true
		}
		if !ok {
			continue
		}
		res.States[st.Proc.Key()] = st
		checked++
	}
	res.Scanned = checked
	return res
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

// readProcIdentityBrief 轻量读取 comm 与 stat 的 StartTime，用于服务角色识别。
func readProcIdentityBrief(root *fsutil.Root, pid int) (comm string, start uint64, ok bool) {
	base := "/proc/" + strconv.Itoa(pid)
	if s, err := root.ReadString(base + "/stat"); err == nil {
		if c, _, _, _, st, parsed := parseStatFields(s); parsed {
			return strings.TrimSpace(c), st, true
		}
	}
	if c, err := root.ReadString(base + "/comm"); err == nil {
		return strings.TrimSpace(c), 0, true
	}
	return "", 0, false
}

func collectProcState(root *fsutil.Root, pid int, comm string, start uint64, now time.Time, budget *ScanBudget) (*model.ProcState, bool, bool) {
	base := "/proc/" + strconv.Itoa(pid)
	st := &model.ProcState{
		Proc:       model.ProcessKey{PID: pid, StartTime: start},
		Comm:       comm,
		ObservedAt: now,
	}
	if !budget.Allow() {
		return nil, false, true
	}
	if lines, err := root.ReadLines(base + "/status"); err == nil {
		for _, l := range lines {
			switch {
			case strings.HasPrefix(l, "Uid:"):
				fs := strings.Fields(strings.TrimPrefix(l, "Uid:"))
				if len(fs) > 0 {
					st.UID, _ = strconv.Atoi(fs[0])
				}
				if len(fs) > 1 {
					st.EUID, _ = strconv.Atoi(fs[1])
				}
			case strings.HasPrefix(l, "CapEff:"):
				st.CapEff = strings.TrimSpace(strings.TrimPrefix(l, "CapEff:"))
			}
		}
	}
	if !budget.Allow() {
		return nil, false, true
	}
	if target, err := os.Readlink(root.Path(base + "/exe")); err == nil {
		st.Exe = target
	}
	if !budget.Allow() {
		return nil, false, true
	}
	if target, err := os.Readlink(root.Path(base + "/cwd")); err == nil {
		st.Cwd = target
	}
	if !budget.Allow() {
		return nil, false, true
	}
	st.MappedFiles, st.AnonExec = readProcMaps(root, base+"/maps", budget)
	if budget.Expired() {
		return nil, false, true
	}
	st.OpenWrite = readProcOpenWrite(root, base, budget)
	if budget.Expired() {
		return nil, false, true
	}
	st.Container = containers.ResolveContainer(root, pid)
	return st, true, false
}

// readProcMaps 解析 /proc/<pid>/maps，返回带路径的映射文件与可执行匿名映射。
// 受 1MB 大小上限与逐阶段截止时间约束。
func readProcMaps(root *fsutil.Root, mapsPath string, budget *ScanBudget) (mapped, anonExec []string) {
	content, err := root.ReadString(mapsPath)
	if err != nil || content == "" {
		return nil, nil
	}
	if len(content) > procStateMaxMapsSize {
		content = content[:procStateMaxMapsSize]
	}
	seenMap := map[string]bool{}
	seenAnon := map[string]bool{}
	for idx, line := range strings.Split(content, "\n") {
		if idx%64 == 0 && budget.Expired() {
			break
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		perms := fields[1]
		file := ""
		if len(fields) >= 6 {
			file = strings.Join(fields[5:], " ")
		}
		if file != "" {
			if strings.HasPrefix(file, "[") {
				continue // [heap] [stack] [vdso] 等
			}
			if strings.Contains(file, "memfd:") {
				if !seenAnon[file] {
					seenAnon[file] = true
					anonExec = append(anonExec, file)
				}
				continue
			}
			if !seenMap[file] {
				seenMap[file] = true
				mapped = append(mapped, file)
			}
			continue
		}
		if strings.Contains(perms, "x") {
			key := fields[0] + " " + perms
			if !seenAnon[key] {
				seenAnon[key] = true
				anonExec = append(anonExec, key)
			}
		}
	}
	sort.Strings(mapped)
	sort.Strings(anonExec)
	return mapped, anonExec
}

// readProcOpenWrite 找出服务进程以写模式打开且位于敏感/业务目录的文件。
// 受 512 FD 上限与逐阶段截止时间约束。
func readProcOpenWrite(root *fsutil.Root, base string, budget *ScanBudget) []string {
	fds, err := root.ReadDir(base + "/fd")
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for i, fd := range fds {
		if i >= procStateMaxFDs || (i%16 == 0 && budget.Expired()) {
			break
		}
		link, err := os.Readlink(root.Path(base + "/fd/" + fd.Name()))
		if err != nil || !strings.HasPrefix(link, "/") {
			continue
		}
		if classifyPath(link) == "" {
			continue
		}
		flagsStr := ""
		if info, err := root.ReadString(base + "/fdinfo/" + fd.Name()); err == nil {
			for _, l := range strings.Split(info, "\n") {
				if strings.HasPrefix(l, "flags:") {
					flagsStr = strings.TrimSpace(strings.TrimPrefix(l, "flags:"))
					break
				}
			}
		}
		flags, _ := strconv.ParseUint(flagsStr, 8, 64)
		if flagsStr == "" || flags&3 == 0 { // 非写模式（O_WRONLY=1 / O_RDWR=2）
			continue
		}
		if !seen[link] {
			seen[link] = true
			out = append(out, link)
		}
	}
	sort.Strings(out)
	return out
}

func isSuspiciousLibPath(p string) bool {
	if !strings.Contains(p, ".so") && !strings.Contains(p, ".jar") {
		return false
	}
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/", "/var/lib/", "/opt/", "/srv/", "/data/", "/usr/lib/mysql/plugin/", "/usr/lib64/mysql/plugin/", "/usr/lib/redis/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

func isDBPluginPath(p string) bool {
	for _, d := range []string{"/usr/lib/mysql/plugin/", "/usr/lib64/mysql/plugin/", "/usr/lib/redis/", "/var/lib/mysql/", "/var/lib/redis/", "/var/lib/postgresql/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

func toSet(list []string) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, s := range list {
		m[s] = true
	}
	return m
}
