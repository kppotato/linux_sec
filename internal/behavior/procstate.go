package behavior

import (
	"errors"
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
//
// 关键约束：
//   - 阶段一只读 comm/stat，普通进程不消耗服务进程深度预算；
//   - maps / FD / fdinfo 使用真正的限量读取，不先全量读取再截断；
//   - 不完整快照绝不判定原有映射/FD 消失，也不清理未检查进程的历史基线；
//   - 轮转调度兼顾新进程优先级与历史进程公平性，记录最长未检查时间与失败原因。

const (
	procStateMaxFDs           = 512
	procStateMaxMapsSize      = 1 << 20
	procStateMaxProcs         = 64 // 默认单轮最多深检的服务进程数
	procStatePerProcMax       = 100 * time.Millisecond
	procStateLightMaxProcs    = 20000
	procStateFDInfoMaxBytes   = 8 << 10
	procStateStatusMaxBytes   = 64 << 10
	procStateStatMaxBytes     = 4 << 10
	procStateCommMaxBytes     = 256
	procStateFreshPriorityDiv = 4   // 每轮最多 1/4 名额优先给新启动/未深检服务进程
	procStateMaxAttempts      = 128 // 单轮进入深检流程的候选尝试次数硬上限（含退出/PID 复用/失败进程）
	procStateMaxWorkers       = 8   // 并发深检 worker 硬上限，避免配置过大导致瞬时 goroutine 过多
)

// ProcStateOptions 服务进程深度检查的可配置上限。
type ProcStateOptions struct {
	MaxMapsBytes  int64
	MaxFDs        int
	MaxFDInfoSize int64
	MaxProcs      int
	// MaxAttempts 单轮进入深度检查流程的候选尝试次数上限（含进程退出/PID 复用/读取失败）。
	// 与 MaxProcs（成功深检数）分开：大量进程快速创建退出时也不会产生额外扫描风暴。
	MaxAttempts   int
	PerProcMax    time.Duration
	LightMaxProcs int
	// MapsInterval maps 深度检查的独立周期；<=0 表示每轮深检都读取 maps（默认，兼容旧行为）。
	// 与 FDInterval 分开后可按业务压力独立降低 maps（内存马/异常模块）或 FD（写模式敏感文件）的检查频率。
	MapsInterval time.Duration
	// FDInterval FD/fdinfo 深度检查的独立周期；<=0 表示每轮深检都读取 fd（默认，兼容旧行为）。
	FDInterval time.Duration
	// MaxWorkers 并发深检 worker 数（1~procStateMaxWorkers）；<=0 或 1 表示串行执行（默认，兼容旧行为）。
	// Agent 会按资源模式（normal/pressure/critical）动态设置：压力下降低并发，critical 暂停深检。
	MaxWorkers int
}

// DefaultProcStateOptions 返回默认上限。
func DefaultProcStateOptions() ProcStateOptions {
	return ProcStateOptions{
		MaxMapsBytes:  procStateMaxMapsSize,
		MaxFDs:        procStateMaxFDs,
		MaxFDInfoSize: procStateFDInfoMaxBytes,
		MaxProcs:      procStateMaxProcs,
		MaxAttempts:   procStateMaxAttempts,
		PerProcMax:    procStatePerProcMax,
		LightMaxProcs: procStateLightMaxProcs,
	}
}

func (o ProcStateOptions) normalized() ProcStateOptions {
	d := DefaultProcStateOptions()
	if o.MaxMapsBytes <= 0 {
		o.MaxMapsBytes = d.MaxMapsBytes
	}
	if o.MaxFDs <= 0 {
		o.MaxFDs = d.MaxFDs
	}
	if o.MaxFDInfoSize <= 0 {
		o.MaxFDInfoSize = d.MaxFDInfoSize
	}
	if o.MaxProcs <= 0 {
		o.MaxProcs = d.MaxProcs
	}
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = o.MaxProcs * 2
		if o.MaxAttempts < o.MaxProcs {
			o.MaxAttempts = o.MaxProcs
		}
	}
	if o.MaxAttempts < o.MaxProcs {
		o.MaxAttempts = o.MaxProcs
	}
	if o.PerProcMax <= 0 {
		o.PerProcMax = d.PerProcMax
	}
	if o.LightMaxProcs <= 0 {
		o.LightMaxProcs = d.LightMaxProcs
	}
	if o.MaxWorkers <= 0 {
		o.MaxWorkers = 1
	}
	if o.MaxWorkers > procStateMaxWorkers {
		o.MaxWorkers = procStateMaxWorkers
	}
	return o
}

// ProcScanResult 单轮深度扫描结果与完整性标记。
// Complete=true 仅当本轮范围内所有必要读取均完成；只有 Complete=true 时才允许清理历史基线。
type ProcScanResult struct {
	States map[string]*model.ProcState
	// Complete = SnapshotComplete && DeepScanComplete（兼容旧口径）。
	Complete bool
	// SnapshotComplete 表示进程枚举（/proc 全量 PID + 轻量识别服务角色）完整：
	// 没有目录截断、没有枚举预算提前退出、没有影响进程存在性判断的读取错误。
	// 只有 SnapshotComplete=true 才允许清理“未再出现”的历史进程基线；
	// 深度检查不完整不代表进程不存在，不得用于清理基线。
	SnapshotComplete bool
	// DeepScanComplete 表示本轮枚举到的服务进程深度检查（maps/fd/fdinfo）全部完成。
	DeepScanComplete bool
	Truncated        bool // 因预算/数量限制提前停止
	Partial          bool // 部分必要数据读取失败（非进程正常退出）
	Scanned          int
	Total            int // /proc 发现的进程总数
	ServiceTotal     int // 识别出的服务进程数
	Attempted        int // 进入深度检查的候选数
	Skipped          int // 因预算/上限未深检的进程数
	TimedOut         int // 单进程深检超时数
	Failed           int // 读取失败数
	MaxUnchecked     time.Duration
	FailReasons      map[string]string
	// FailKinds 失败分类（permission/read/parse/truncated/timeout/panic），
	// FailStreaks 各进程连续失败轮数（成功后清零，进程退出清理），用于区分权限不足/读取/解析失败。
	FailKinds   map[string]string
	FailStreaks map[string]int
	// Enumerated 本轮枚举到的全部服务进程 key（含因预算未深检的），用于安全清理退出基线。
	Enumerated map[string]bool
	// MapsChecked/FDChecked 本轮实际读取成功（完整）的进程 key，用于 diff 与记录各自独立周期。
	// 未到周期而被延后（deferred）或读取不完整时不在集合中：沿用旧基线且不跑对应规则，避免误报。
	MapsChecked map[string]bool
	FDChecked   map[string]bool
	// MapsScanned/FDScanned 本轮实际读取 maps / fd 的进程数；
	// MapsDeferred/FDDeferred 本轮因未到独立周期而跳过读取的进程数（正常调度，不是失败）。
	MapsScanned  int
	FDScanned    int
	MapsDeferred int
	FDDeferred   int
	// Workers 本轮实际使用的并发深检 worker 数（0 表示没有服务进程需要深检）。
	Workers int
	// LastSnapshotAt 最近一次进程枚举（/proc 快照）时间；LastMapsCheck / LastFDCheck 最近一次实际读取 maps / fd 的时间。
	LastSnapshotAt time.Time
	// LastSnapshotComplete 最近一次实际完成的进程枚举是否完整（与 SnapshotComplete 区分：
	// SnapshotComplete 仅表示当前轮次；深检暂停/未枚举轮次不改变 LastSnapshotComplete）。
	LastSnapshotComplete bool
	LastMapsCheck        time.Time
	LastFDCheck          time.Time
}

// ProcStateWatcher 维护服务进程自身状态快照，diff 产生行为事件。
type ProcStateWatcher struct {
	mu          sync.Mutex
	opt         ProcStateOptions
	prev        map[string]*model.ProcState // ProcessKey.Key() -> 上次快照
	lastChecked map[string]time.Time        // 最近一次成功深检（身份/status）时间
	lastMaps    map[string]time.Time        // 最近一次成功读取 maps 的时间（独立周期）
	lastFD      map[string]time.Time        // 最近一次成功读取 fd/fdinfo 的时间（独立周期）
	failures    map[string]string           // 最近一次失败原因
	failKinds   map[string]string           // 最近一次失败分类
	failStreaks map[string]int              // 连续失败轮数（成功/退出清理）
	skipped     int64                       // 因资源压力/预算跳过或未深检的进程次数
	cursor      int                         // 服务进程轮转起点
	lastRes     ProcScanResult
	// 最近一次成功枚举/深检时间，用于 Agent 自身健康状态上报（深检暂停时仍保留上次时间）。
	lastSnapshotAt       time.Time
	lastSnapshotComplete bool
	lastMapsAt           time.Time
	lastFDAt             time.Time
}

// NewProcStateWatcher 创建服务进程自身状态监测器（默认上限）。
func NewProcStateWatcher() *ProcStateWatcher {
	return NewProcStateWatcherWithOptions(DefaultProcStateOptions())
}

// NewProcStateWatcherWithOptions 创建可配置上限的监测器。
func NewProcStateWatcherWithOptions(opt ProcStateOptions) *ProcStateWatcher {
	return &ProcStateWatcher{
		opt:         opt.normalized(),
		prev:        map[string]*model.ProcState{},
		lastChecked: map[string]time.Time{},
		lastMaps:    map[string]time.Time{},
		lastFD:      map[string]time.Time{},
		failures:    map[string]string{},
		failKinds:   map[string]string{},
		failStreaks: map[string]int{},
	}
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
	if w.lastChecked == nil {
		w.lastChecked = map[string]time.Time{}
	}
	if w.lastMaps == nil {
		w.lastMaps = map[string]time.Time{}
	}
	if w.lastFD == nil {
		w.lastFD = map[string]time.Time{}
	}
	if w.failures == nil {
		w.failures = map[string]string{}
	}
	if w.failKinds == nil {
		w.failKinds = map[string]string{}
	}
	if w.failStreaks == nil {
		w.failStreaks = map[string]int{}
	}
	if !deep {
		w.skipped += int64(len(w.prev))
		w.lastRes = ProcScanResult{
			Complete: false, SnapshotComplete: false, DeepScanComplete: false, Truncated: true, Skipped: len(w.prev),
			LastSnapshotAt: w.lastSnapshotAt, LastSnapshotComplete: w.lastSnapshotComplete,
			LastMapsCheck: w.lastMapsAt, LastFDCheck: w.lastFDAt,
		}
		return nil
	}
	result := collectProcStates(root, now, budget, w.cursor, w.opt, w.lastChecked, w.lastMaps, w.lastFD)
	if result.SnapshotComplete {
		w.lastSnapshotAt = now
	}
	// 最近一次实际完成枚举的完整性：只要本轮执行了枚举就更新（即使不完整，也如实反映最近一次快照状态）。
	w.lastSnapshotComplete = result.SnapshotComplete
	result.LastSnapshotComplete = w.lastSnapshotComplete
	if result.MapsScanned > 0 {
		w.lastMapsAt = now
	}
	if result.FDScanned > 0 {
		w.lastFDAt = now
	}
	result.LastSnapshotAt = w.lastSnapshotAt
	result.LastMapsCheck = w.lastMapsAt
	result.LastFDCheck = w.lastFDAt
	w.lastRes = result
	w.cursor = nextCursor(w.cursor, result.Attempted)
	if !result.DeepScanComplete {
		w.skipped += int64(result.Skipped + result.TimedOut + result.Failed)
	}
	for k, reason := range result.FailReasons {
		w.failures[k] = reason
		if kind := result.FailKinds[k]; kind != "" {
			w.failKinds[k] = kind
		}
		w.failStreaks[k]++
	}
	for key := range result.States {
		delete(w.failures, key)
		delete(w.failKinds, key)
		delete(w.failStreaks, key)
	}
	w.lastRes = result

	var out []model.BehaviorEvent
	seen := map[string]bool{}
	for key, st := range result.States {
		seen[key] = true
		old, had := w.prev[key]
		// maps/FD 未到独立周期或快照不完整时，均不得判定原有映射/FD 消失：
		// 沿用旧值并跳过对应规则 diff，仅更新身份/状态等轻量部分。
		mapsOK := result.MapsChecked[key]
		fdOK := result.FDChecked[key]
		if !mapsOK && old != nil {
			st.MappedFiles = old.MappedFiles
			st.AnonExec = old.AnonExec
		}
		if !fdOK && old != nil {
			st.OpenWrite = old.OpenWrite
		}
		w.prev[key] = st
		w.lastChecked[key] = now
		if mapsOK {
			w.lastMaps[key] = now
		}
		if fdOK {
			w.lastFD[key] = now
		}
		delete(w.failures, key)
		var oldState *model.ProcState
		if had {
			oldState = old
		}
		out = append(out, evaluateProcState(st, oldState, !had, mapsOK, fdOK, hostID, now)...)
	}
	// 只有进程枚举完整（SnapshotComplete）时才允许清理“本轮枚举中已不存在”的进程基线：
	// 深度检查不完整（预算/数量截断、单进程超时、读取失败）不等于进程退出——
	// 已枚举但未深检的服务进程保留旧基线（seen 仅含深检成功的进程，Enumerated 含全部枚举到的服务进程）；
	// 枚举不完整（/proc 截断/读取失败）时整体保留基线，不生成错误的退出判断。
	if result.SnapshotComplete {
		for key := range w.prev {
			if !result.Enumerated[key] {
				delete(w.prev, key)
				delete(w.lastChecked, key)
				delete(w.lastMaps, key)
				delete(w.lastFD, key)
				delete(w.failures, key)
				delete(w.failKinds, key)
				delete(w.failStreaks, key)
			}
		}
	}
	_ = seen
	// 统计 longest unchecked（以当前 prev 中服务进程为口径，不含已清理的退出进程）。
	var maxUnchecked time.Duration
	for key := range w.prev {
		at, ok := w.lastChecked[key]
		if !ok {
			maxUnchecked = now.Sub(time.Time{})
			continue
		}
		if d := now.Sub(at); d > maxUnchecked {
			maxUnchecked = d
		}
	}
	if maxUnchecked < 0 {
		maxUnchecked = 0
	}
	w.lastRes.MaxUnchecked = maxUnchecked
	// 基线清理后再同步一次失败连续计数快照，避免包含已退出进程。
	w.lastRes.FailStreaks = make(map[string]int, len(w.failStreaks))
	for k, v := range w.failStreaks {
		w.lastRes.FailStreaks[k] = v
	}
	return out
}

// SetMaxProcs 按当前资源模式动态调整单轮服务进程深检上限。
func (w *ProcStateWatcher) SetMaxProcs(n int) {
	if w == nil || n <= 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	old := w.opt.MaxProcs
	w.opt.MaxProcs = n
	// MaxAttempts 随 MaxProcs 同步放大（2 倍），避免大量退出/失败进程耗尽尝试次数。
	if w.opt.MaxAttempts < n || w.opt.MaxAttempts == old*2 || w.opt.MaxAttempts == 0 {
		w.opt.MaxAttempts = n * 2
	}
}

// SetPartIntervals 按资源模式动态调整 maps / FD 独立检查周期（压力下降频，0 表示每轮深检都读取）。
func (w *ProcStateWatcher) SetPartIntervals(maps, fd time.Duration) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.opt.MapsInterval = maps
	w.opt.FDInterval = fd
}

// SetMaxWorkers 按当前资源模式动态调整并发深检 worker 数（1 表示串行）。
func (w *ProcStateWatcher) SetMaxWorkers(n int) {
	if w == nil || n <= 0 {
		return
	}
	if n > procStateMaxWorkers {
		n = procStateMaxWorkers
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.opt.MaxWorkers = n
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

// FailStreaks 返回各进程当前连续失败轮数（按 ProcessKey；成功后清零）。
func (w *ProcStateWatcher) FailStreaks() map[string]int {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]int, len(w.failStreaks))
	for k, v := range w.failStreaks {
		out[k] = v
	}
	return out
}

// FailKinds 返回最近一次失败分类（permission/read/parse/truncated/timeout/panic）。
func (w *ProcStateWatcher) FailKinds() map[string]string {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]string, len(w.failKinds))
	for k, v := range w.failKinds {
		out[k] = v
	}
	return out
}

// FailReasons 返回最近一次记录的读取失败原因（按 ProcessKey）。
func (w *ProcStateWatcher) FailReasons() map[string]string {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]string, len(w.failures))
	for k, v := range w.failures {
		out[k] = v
	}
	return out
}

func nextCursor(cur, attempted int) int {
	if attempted <= 0 {
		return cur
	}
	return cur + attempted
}

// evaluateProcState 对比服务进程状态并产出事件。
// mapsOK/fdOK=false 表示该部分快照不完整，跳过对应规则，避免误判。
// first=true 表示首次观察：不再无条件信任为基线——敏感目录下的 .so/插件、写模式打开敏感文件、
// 可执行匿名映射（非 JIT 运行时）在首次观察时同样告警，避免"先注入后启动 Agent"的盲区。
func evaluateProcState(st *model.ProcState, old *model.ProcState, first, mapsOK, fdOK bool, hostID string, now time.Time) []model.BehaviorEvent {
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
	if mapsOK {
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
	}
	if fdOK {
		for _, f := range st.OpenWrite {
			if prevOpen[f] || classifyPath(f) == "" {
				continue
			}
			out = append(out, selfEvent("BEH-021", st, hostID, now,
				"服务进程写模式打开敏感文件",
				"以写模式打开: "+f+suffix, "T1098"))
		}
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
// ② 仅对服务角色按轮转起点与新进程优先顺序执行深度检查，分阶段检查截止时间并限制单进程耗时。
func collectProcStates(root *fsutil.Root, now time.Time, budget *ScanBudget, cursor int, opt ProcStateOptions, lastChecked, lastMaps, lastFD map[string]time.Time) ProcScanResult {
	opt = opt.normalized()
	res := ProcScanResult{
		States:           map[string]*model.ProcState{},
		SnapshotComplete: true,
		DeepScanComplete: true,
		Enumerated:       map[string]bool{},
		FailReasons:      map[string]string{},
		FailKinds:        map[string]string{},
		MapsChecked:      map[string]bool{},
		FDChecked:        map[string]bool{},
	}
	names, dirTrunc, err := root.ReadDirNamesLimit("/proc", opt.LightMaxProcs)
	if err != nil {
		res.SnapshotComplete = false
		res.DeepScanComplete = false
		res.Complete = false
		res.Partial = true
		res.Failed++
		res.FailReasons["/proc"] = err.Error()
		res.FailKinds["/proc"] = classifyProcErr(err)
		return res
	}
	res.Total = len(names)
	if dirTrunc {
		res.SnapshotComplete = false
		res.DeepScanComplete = false
		res.Complete = false
		res.Truncated = true
		res.Skipped += 1
	}

	// 阶段一：轻量识别服务角色（只读 comm/stat，不读 maps/fd/fdinfo）。
	// 使用独立条目上限，避免普通进程耗尽深度检查预算；时间上限仍与总预算共享。
	lightBudget := NewScanBudgetWithDeadline(budget.Deadline(), opt.LightMaxProcs)
	var services []procCandidate
	for _, name := range names {
		if !lightBudget.Allow() {
			res.SnapshotComplete = false
			res.DeepScanComplete = false
			res.Truncated = true
			res.Skipped += len(names) - len(services)
			break
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 {
			continue
		}
		comm, start, ok, readErr := readProcIdentityBrief(root, pid, opt)
		if readErr != nil && !os.IsNotExist(readErr) {
			// 进程存在但无法读取身份（权限/IO 错误）：无法确认它是否为服务进程，
			// 属于枚举不完整，不得据此清理任何基线。
			res.Partial = true
			res.SnapshotComplete = false
			res.Failed++
			key := "pid=" + strconv.Itoa(pid)
			res.FailReasons[key] = readErr.Error()
			res.FailKinds[key] = classifyProcErr(readErr)
			continue
		}
		if !ok || !IsServiceProc(comm) {
			continue
		}
		services = append(services, procCandidate{
			pid:   pid,
			comm:  comm,
			start: start,
			key:   model.ProcessKey{PID: pid, StartTime: start}.Key(),
		})
		res.Enumerated[model.ProcessKey{PID: pid, StartTime: start}.Key()] = true
	}
	res.ServiceTotal = len(services)
	if len(services) == 0 {
		res.Complete = res.SnapshotComplete && res.DeepScanComplete
		return res
	}
	sort.Slice(services, func(i, j int) bool { return services[i].pid < services[j].pid })

	// 阶段二：轮转起点 + 新进程优先 + 独立深度预算，保证高 PID 与历史服务进程最终都能被检查。
	// 使用有界 worker 池并发执行单进程深检：worker 数受 MaxWorkers（<=procStateMaxWorkers）约束，
	// 每进程仍使用独立预算（共享总截止时间 + 单进程耗时上限），总预算与 MaxProcs 名额在锁内按串行语义领取，
	// 保证并发不会突破资源上限、不会多扫，也不会因并发改变调度公平性与基线清理条件。
	ordered := scheduleCandidates(services, cursor, opt.MaxProcs, lastChecked)
	workers := opt.MaxWorkers
	if workers < 1 {
		workers = 1
	}
	if workers > len(ordered) {
		workers = len(ordered)
	}
	if workers > opt.MaxProcs {
		workers = opt.MaxProcs
	}
	pool := newProcScanPool(ordered, now, budget, opt, lastMaps, lastFD, workers)
	if workers > 1 {
		var wg sync.WaitGroup
		for i := 1; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				pool.work(root)
			}()
		}
		// 调用方线程也作为 worker 参与，MaxWorkers=1 时不创建任何额外 goroutine。
		pool.work(root)
		wg.Wait()
	} else {
		pool.work(root)
	}
	pool.fillResult(&res)
	res.Workers = workers
	res.Scanned = pool.scanned
	res.Complete = res.SnapshotComplete && res.DeepScanComplete
	return res
}

// procScanPool 单轮服务进程深检的有界 worker 池。
// 仅在一轮扫描期间存在，扫描结束即退出，不产生常驻 goroutine。
type procScanPool struct {
	mu           sync.Mutex
	cond         *sync.Cond
	ordered      []procCandidate
	next         int
	inFlight     int
	scanned      int
	attempted    int
	timedOut     int
	failed       int
	skipped      int
	truncated    bool
	deepComplete bool
	partial      bool
	budgetDone   bool
	limitMarked  bool
	attemptStop  bool
	maxProcs     int
	maxAttempts  int
	workers      int
	budget       *ScanBudget
	deadline     time.Time
	perProcMax   time.Duration
	now          time.Time
	opt          ProcStateOptions
	lastMaps     map[string]time.Time
	lastFD       map[string]time.Time
	states       map[string]*model.ProcState
	mapsChecked  map[string]bool
	fdChecked    map[string]bool
	failReasons  map[string]string
	failKinds    map[string]string
	mapsScanned  int
	fdScanned    int
	mapsDeferred int
	fdDeferred   int
}

func newProcScanPool(ordered []procCandidate, now time.Time, budget *ScanBudget, opt ProcStateOptions, lastMaps, lastFD map[string]time.Time, workers int) *procScanPool {
	p := &procScanPool{
		ordered:      ordered,
		deepComplete: true,
		maxProcs:     opt.MaxProcs,
		maxAttempts:  opt.MaxAttempts,
		workers:      workers,
		budget:       budget,
		deadline:     budget.Deadline(),
		perProcMax:   opt.PerProcMax,
		now:          now,
		opt:          opt,
		lastMaps:     lastMaps,
		lastFD:       lastFD,
		states:       map[string]*model.ProcState{},
		mapsChecked:  map[string]bool{},
		fdChecked:    map[string]bool{},
		failReasons:  map[string]string{},
		failKinds:    map[string]string{},
	}
	p.cond = sync.NewCond(&p.mu)
	return p
}

// nextTask 按串行语义领取下一个候选：预算、MaxProcs 名额均在锁内判定；
// 名额被在途任务临时占满时等待任务完成（失败任务会释放名额，继续补位）。
func (p *procScanPool) nextTask() (procCandidate, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		if p.budgetDone || p.next >= len(p.ordered) {
			return procCandidate{}, false
		}
		if p.scanned >= p.maxProcs {
			if !p.limitMarked {
				p.limitMarked = true
				p.truncated = true
				p.deepComplete = false
				p.skipped += len(p.ordered) - p.next
			}
			return procCandidate{}, false
		}
		// 尝试次数上限：所有进入深检流程的 PID（含已退出/PID 复用/读取失败）都计入 Attempted，
		// 避免进程快速创建退出时因不增加 scanned 而无限补位产生扫描风暴。
		if p.maxAttempts > 0 && p.attempted >= p.maxAttempts {
			if !p.attemptStop {
				p.attemptStop = true
				p.truncated = true
				p.deepComplete = false
				p.skipped += len(p.ordered) - p.next
			}
			return procCandidate{}, false
		}
		if p.scanned+p.inFlight >= p.maxProcs {
			p.cond.Wait()
			continue
		}
		if !p.budget.Allow() {
			p.budgetDone = true
			p.truncated = true
			p.deepComplete = false
			p.skipped += len(p.ordered) - p.next
			return procCandidate{}, false
		}
		c := p.ordered[p.next]
		p.next++
		p.inFlight++
		p.attempted++
		return c, true
	}
}

func (p *procScanPool) work(root *fsutil.Root) {
	for {
		c, ok := p.nextTask()
		if !ok {
			return
		}
		// 单进程独立最大耗时，避免一个异常慢的 procfs 读取耗尽整轮预算；
		// 无总预算（离线/测试）时不额外施加单进程截止时间。
		var perProc *ScanBudget
		if !p.deadline.IsZero() {
			perProc = NewScanBudgetWithDeadline(earlier(p.deadline, time.Now().Add(p.perProcMax)), 0)
		}
		// maps 与 FD/fdinfo 各自独立周期：未到期时只做轻量身份/status 检查并沿用旧基线，
		// 不读取对应 procfs 文件、不产生“消失”误判，也不计入不完整/失败。
		checkMaps := procPartDue(p.lastMaps, c.key, p.now, p.opt.MapsInterval)
		checkFD := procPartDue(p.lastFD, c.key, p.now, p.opt.FDInterval)
		cr := runProcCollect(root, c, p.now, perProc, p.opt, checkMaps, checkFD)
		p.mu.Lock()
		p.inFlight--
		p.mergeLocked(c, checkMaps, checkFD, cr)
		p.cond.Broadcast()
		p.mu.Unlock()
	}
}

// runProcCollect 执行单进程深检并隔离 panic，避免异常数据导致整个 Agent 退出。
func runProcCollect(root *fsutil.Root, c procCandidate, now time.Time, budget *ScanBudget, opt ProcStateOptions, checkMaps, checkFD bool) (cr procCollectResult) {
	defer func() {
		if r := recover(); r != nil {
			cr = procCollectResult{FailKind: ProcFailPanic, FailReason: fmt.Sprintf("深度检查异常: %v", r)}
		}
	}()
	return collectProcState(root, c.pid, c.comm, c.start, now, budget, opt, checkMaps, checkFD)
}

func (p *procScanPool) mergeLocked(c procCandidate, checkMaps, checkFD bool, cr procCollectResult) {
	if !checkMaps {
		p.mapsDeferred++
	}
	if !checkFD {
		p.fdDeferred++
	}
	if cr.TimedOut {
		p.timedOut++
		p.deepComplete = false
		p.truncated = true
		p.failReasons[c.key] = "单进程深度检查超时"
		p.failKinds[c.key] = ProcFailTimeout
		return
	}
	if cr.Gone {
		// 进程已退出或 PID 被复用：跳过本轮状态更新，不覆盖旧基线、不产生事件、不计失败。
		return
	}
	if !cr.OK {
		if cr.FailReason != "" {
			p.failed++
			p.partial = true
			p.deepComplete = false
			p.failReasons[c.key] = cr.FailReason
			kind := cr.FailKind
			if kind == "" {
				kind = ProcFailRead
			}
			p.failKinds[c.key] = kind
		}
		return
	}
	st := cr.State
	key := st.Proc.Key()
	p.states[key] = st
	if checkMaps && cr.MapsChecked {
		p.mapsChecked[key] = true
		p.mapsScanned++
	}
	if checkFD && cr.FDChecked {
		p.fdChecked[key] = true
		p.fdScanned++
	}
	if st.MapsIncomplete || st.FDIncomplete {
		p.partial = true
		p.deepComplete = false
		p.failReasons[c.key] = "maps/FD 快照超限，部分数据不完整（已保留旧基线）"
		p.failKinds[c.key] = ProcFailTruncated
	}
	p.scanned++
}

func (p *procScanPool) fillResult(res *ProcScanResult) {
	res.States = p.states
	res.MapsChecked = p.mapsChecked
	res.FDChecked = p.fdChecked
	res.Attempted = p.attempted
	res.TimedOut = p.timedOut
	res.Failed += p.failed
	res.Skipped += p.skipped
	res.Truncated = res.Truncated || p.truncated
	res.Partial = res.Partial || p.partial
	res.DeepScanComplete = res.DeepScanComplete && p.deepComplete
	res.MapsScanned = p.mapsScanned
	res.FDScanned = p.fdScanned
	res.MapsDeferred = p.mapsDeferred
	res.FDDeferred = p.fdDeferred
	for k, v := range p.failReasons {
		res.FailReasons[k] = v
	}
	for k, v := range p.failKinds {
		res.FailKinds[k] = v
	}
}

type procCandidate struct {
	pid       int
	comm      string
	start     uint64
	key       string
	checkedAt time.Time
	highRisk  bool
}

// isHighRiskService 判断是否为优先插队的高风险业务服务（数据库/缓存）。
// Web 服务（nginx/java 等）数量通常较多，不纳入插队名额，避免稀释数据库/缓存等高价值目标的优先级。
func isHighRiskService(comm string) bool {
	return isDBServer(comm)
}

// scheduleCandidates 在轮转顺序基础上实施分层调度：
//  1. 新启动/从未深检的服务进程优先（受名额上限约束）；
//  2. 高风险业务服务（数据库/缓存/Web）可插队（受名额与总预算约束）；
//  3. 其余已检查进程按最近深检时间升序，长期未扫描者优先；
//  4. 轮转起点持续推进，保证高 PID 与历史进程最终都会覆盖，不被新进程永久挤掉。
func scheduleCandidates(services []procCandidate, cursor, maxProcs int, lastChecked map[string]time.Time) []procCandidate {
	start := cursor % len(services)
	if start < 0 {
		start = 0
	}
	rotated := make([]procCandidate, 0, len(services))
	rotated = append(rotated, services[start:]...)
	rotated = append(rotated, services[:start]...)
	for i := range rotated {
		rotated[i].checkedAt = lastChecked[rotated[i].key]
		rotated[i].highRisk = isHighRiskService(rotated[i].comm)
	}

	var freshHigh, freshNormal, highKnown, normalKnown []procCandidate
	for _, c := range rotated {
		switch {
		case c.checkedAt.IsZero() && c.highRisk:
			freshHigh = append(freshHigh, c)
		case c.checkedAt.IsZero():
			freshNormal = append(freshNormal, c)
		case c.highRisk:
			highKnown = append(highKnown, c)
		default:
			normalKnown = append(normalKnown, c)
		}
	}
	// 按最近检查时间升序（最久未检查优先），相同时间按 PID 升序保证确定性覆盖，
	// 避免轮转起点与排序耦合造成周期性跳过某些进程。
	byOldest := func(list []procCandidate) {
		sort.Slice(list, func(i, j int) bool {
			if !list[i].checkedAt.Equal(list[j].checkedAt) {
				return list[i].checkedAt.Before(list[j].checkedAt)
			}
			return list[i].pid < list[j].pid
		})
	}
	byOldest(freshHigh)
	byOldest(freshNormal)
	byOldest(highKnown)
	byOldest(normalKnown)

	highQuota := maxProcs / procStateFreshPriorityDiv
	if highQuota < 1 {
		highQuota = 1
	}
	freshQuota := maxProcs - highQuota - 1 // 至少留 1 个名额给长期未检查的历史进程
	if freshQuota < 1 {
		freshQuota = 1
	}
	out := make([]procCandidate, 0, len(rotated))
	used := map[string]bool{}
	take := func(list []procCandidate, limit int) {
		for i, c := range list {
			if limit > 0 && i >= limit {
				break
			}
			if !used[c.key] {
				out = append(out, c)
				used[c.key] = true
			}
		}
	}
	// 先覆盖所有“从未深检”的新进程（高危保底名额 + 普通名额 + 剩余新进程），
	// 再让历史高危服务插队，最后是长期未检查的普通服务：
	// 避免历史高危进程每轮固定占用名额、反复深检同一批进程而拖慢新进程与轮转覆盖。
	take(freshHigh, highQuota)    // 新启动的高危服务优先
	take(freshNormal, freshQuota) // 新启动的普通服务优先，受名额限制
	take(freshHigh, 0)            // 其余新启动高危服务
	take(freshNormal, 0)          // 其余新启动普通服务
	take(highKnown, highQuota)    // 历史高危服务插队，受名额与总预算约束
	take(normalKnown, 0)          // 长期未检查的普通服务优先
	take(highKnown, 0)
	return out
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

// procPartDue 判断某个服务进程的 maps 或 FD 部分本轮是否到期。
// interval<=0 或从未成功检查过视为到期（首次观察必须完整建立基线）。
func procPartDue(last map[string]time.Time, key string, now time.Time, interval time.Duration) bool {
	if interval <= 0 {
		return true
	}
	at, ok := last[key]
	if !ok || at.IsZero() {
		return true
	}
	return now.Sub(at) >= interval
}

// readProcIdentityBrief 轻量限量读取 stat 的 comm 与 StartTime，用于服务角色识别。
// 身份必须来自可解析的 stat；解析失败时不得回退为 StartTime=0 的“有效身份”，
// 否则 PID 复用时会与旧基线混淆。stat 不存在表示进程已退出（ok=false, readErr=nil）。
func readProcIdentityBrief(root *fsutil.Root, pid int, opt ProcStateOptions) (comm string, start uint64, ok bool, readErr error) {
	base := "/proc/" + strconv.Itoa(pid)
	data, trunc, err := root.ReadBytesLimit(base+"/stat", procStateStatMaxBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return "", 0, false, nil
		}
		return "", 0, false, err
	}
	if trunc {
		return "", 0, false, errors.New("stat 超过轻量读取上限")
	}
	c, _, _, _, st, parsed := parseStatFields(string(data))
	if !parsed {
		return "", 0, false, errors.New("解析 stat 失败，无法确认进程身份")
	}
	return strings.TrimSpace(c), st, true, nil
}

// readProcStartTime 读取并解析 /proc/<pid>/stat 的 StartTime，用于深检前后复验进程身份。
// 返回 os.ErrNotExist 表示进程已退出；解析失败返回明确错误，绝不伪造 StartTime=0。
func readProcStartTime(root *fsutil.Root, pid int) (uint64, error) {
	base := "/proc/" + strconv.Itoa(pid)
	data, trunc, err := root.ReadBytesLimit(base+"/stat", procStateStatMaxBytes)
	if err != nil {
		return 0, err
	}
	if trunc {
		return 0, errors.New("stat 超过读取上限")
	}
	_, _, _, _, st, parsed := parseStatFields(string(data))
	if !parsed {
		return 0, errors.New("解析 stat 失败")
	}
	return st, nil
}

// procCollectResult 单进程深度检查结果。
// MapsChecked/FDChecked 仅表示对应部分“到期且读取完整成功”；
// 未到期（deferred）或超限（Incomplete）均为 false，由调用方沿用旧基线并跳过对应 diff。
// 进程状态读取失败分类（区分正常退出/Gone、权限不足、读取失败、解析失败、超限、超时）。
const (
	ProcFailPermission = "permission"
	ProcFailRead       = "read"
	ProcFailParse      = "parse"
	ProcFailTruncated  = "truncated"
	ProcFailTimeout    = "timeout"
	ProcFailPanic      = "panic"
)

// classifyProcErr 将非“进程已退出”的读取错误归类，供失败统计与排障使用。
func classifyProcErr(err error) string {
	if err == nil {
		return ""
	}
	if os.IsPermission(err) {
		return ProcFailPermission
	}
	msg := err.Error()
	if strings.Contains(msg, "解析") {
		return ProcFailParse
	}
	if strings.Contains(msg, "超过") && strings.Contains(msg, "上限") {
		return ProcFailTruncated
	}
	return ProcFailRead
}

type procCollectResult struct {
	State    *model.ProcState
	OK       bool
	TimedOut bool
	// Gone 表示进程在深检前/中已退出或 PID 被复用：本次结果不得更新旧基线、不得产生事件。
	Gone        bool
	FailKind    string
	FailReason  string
	MapsChecked bool
	FDChecked   bool
}

func collectProcState(root *fsutil.Root, pid int, comm string, start uint64, now time.Time, budget *ScanBudget, opt ProcStateOptions, checkMaps, checkFD bool) procCollectResult {
	base := "/proc/" + strconv.Itoa(pid)
	st := &model.ProcState{
		Proc:       model.ProcessKey{PID: pid, StartTime: start},
		Comm:       comm,
		ObservedAt: now,
	}
	fail := func(kind, reason string) procCollectResult {
		return procCollectResult{FailKind: kind, FailReason: reason}
	}
	failErr := func(prefix string, err error) procCollectResult {
		return procCollectResult{FailKind: classifyProcErr(err), FailReason: prefix + err.Error()}
	}
	gone := func(reason string) procCollectResult {
		return procCollectResult{Gone: true, FailReason: reason}
	}
	timedOut := procCollectResult{TimedOut: true}
	if !budget.Allow() {
		return timedOut
	}
	// 深检开始前复验 StartTime：防止第一阶段识别后 PID 被复用，把新进程数据归到旧进程基线下。
	if cur, err := readProcStartTime(root, pid); err != nil {
		if os.IsNotExist(err) {
			return gone("深检前进程已退出")
		}
		return failErr("深检前复验 stat 失败: ", err)
	} else if cur != start {
		return gone("深检前 PID 已被复用（StartTime 变化）")
	}
	if lines, trunc, err := root.ReadBytesLimit(base+"/status", procStateStatusMaxBytes); err == nil {
		if trunc {
			return fail(ProcFailTruncated, "status 超过读取上限，身份/权限数据不完整")
		}
		for _, l := range fsutil.SplitLines(lines) {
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
	} else if os.IsNotExist(err) {
		// status 不存在表示进程已退出：不得继续生成 UID/EUID=0 的空状态覆盖旧基线或误报权限变化。
		return gone("读取 status 时进程已退出")
	} else {
		return failErr("读取 status 失败: ", err)
	}
	if !budget.Allow() {
		return timedOut
	}
	if target, err := root.Readlink(base + "/exe"); err == nil {
		st.Exe = target
	}
	if !budget.Allow() {
		return timedOut
	}
	if target, err := root.Readlink(base + "/cwd"); err == nil {
		st.Cwd = target
	}
	if !budget.Allow() {
		return timedOut
	}
	mapsChecked := false
	if checkMaps {
		mapped, anon, mapsTrunc, mapsErr := readProcMaps(root, base+"/maps", budget, opt)
		// maps 不存在时继续读取其余部分，最终由深检后的 StartTime 复验判定进程是否已退出/被复用，
		// 避免把“进程已退出”与“无法读取”混为一谈，也兼容精简测试夹具。
		if mapsErr != nil && !os.IsNotExist(mapsErr) {
			return failErr("读取 maps 失败: ", mapsErr)
		}
		if mapsTrunc {
			st.MapsIncomplete = true
		} else {
			st.MappedFiles, st.AnonExec = mapped, anon
			mapsChecked = true
		}
		if budget.Expired() {
			return timedOut
		}
	}
	fdChecked := false
	if checkFD {
		openWrite, fdTrunc, fdErr := readProcOpenWrite(root, base, budget, opt)
		if fdErr != nil && !os.IsNotExist(fdErr) {
			return failErr("读取 fd 失败: ", fdErr)
		}
		if fdTrunc {
			st.FDIncomplete = true
		} else {
			st.OpenWrite = openWrite
			fdChecked = true
		}
		if budget.Expired() {
			return timedOut
		}
	}
	// 深检完成后再次复验 StartTime：防止扫描过程中 PID 被复用，导致新进程数据写入旧进程基线。
	if cur, err := readProcStartTime(root, pid); err != nil {
		if os.IsNotExist(err) {
			return gone("深检后进程已退出")
		}
		return failErr("深检后复验 stat 失败: ", err)
	} else if cur != start {
		return gone("深检后 PID 已被复用（StartTime 变化）")
	}
	st.Container = containers.ResolveContainer(root, pid)
	return procCollectResult{State: st, OK: true, MapsChecked: mapsChecked, FDChecked: fdChecked}
}

// readProcMaps 使用真正的限量读取（max+1 字节）解析 /proc/<pid>/maps，
// 返回带路径的映射文件、可执行匿名映射与是否超限。超限时不返回半份快照参与 diff。
func readProcMaps(root *fsutil.Root, mapsPath string, budget *ScanBudget, opt ProcStateOptions) (mapped, anonExec []string, truncated bool, err error) {
	data, truncated, err := root.ReadBytesLimit(mapsPath, opt.MaxMapsBytes)
	if err != nil {
		return nil, nil, false, err
	}
	fsutil.RecordMapsRead(len(data))
	if truncated {
		return nil, nil, true, nil
	}
	seenMap := map[string]bool{}
	seenAnon := map[string]bool{}
	for idx, line := range fsutil.SplitLines(data) {
		if idx%64 == 0 && budget.Expired() {
			return mapped, anonExec, true, nil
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
	return mapped, anonExec, false, nil
}

// readProcOpenWrite 找出服务进程以写模式打开且位于敏感/业务目录的文件。
// 目录遍历本身限制在 MaxFDs+1 个条目，fdinfo 使用独立读取上限，预算耗尽立即停止。
func readProcOpenWrite(root *fsutil.Root, base string, budget *ScanBudget, opt ProcStateOptions) (out []string, truncated bool, err error) {
	fds, dirTrunc, err := root.ReadDirNamesLimit(base+"/fd", opt.MaxFDs)
	if err != nil {
		return nil, false, err
	}
	truncated = dirTrunc
	seen := map[string]bool{}
	for i, fd := range fds {
		if i%16 == 0 && budget.Expired() {
			truncated = true
			break
		}
		link, linkErr := root.Readlink(base + "/fd/" + fd)
		if linkErr != nil || !strings.HasPrefix(link, "/") {
			continue
		}
		if classifyPath(link) == "" {
			continue
		}
		if budget.Expired() {
			truncated = true
			break
		}
		info, infoTrunc, infoErr := root.ReadBytesLimit(base+"/fdinfo/"+fd, opt.MaxFDInfoSize)
		if infoErr != nil || infoTrunc {
			truncated = true
			continue
		}
		flagsStr := ""
		for _, l := range fsutil.SplitLines(info) {
			if strings.HasPrefix(l, "flags:") {
				flagsStr = strings.TrimSpace(strings.TrimPrefix(l, "flags:"))
				break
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
	return out, truncated, nil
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
