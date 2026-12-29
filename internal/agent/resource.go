package agent

import (
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// MonitorMode 资源运行模式。
type MonitorMode string

const (
	ModeNormal   MonitorMode = "normal"
	ModePressure MonitorMode = "pressure"
	ModeCritical MonitorMode = "critical"
)

// ResourceLimits 资源预算阈值（目标值，需在生产环境实测校准）。
type ResourceLimits struct {
	// PressureRSSBytes / CriticalRSSBytes Agent 自身 RSS 压力与严重压力阈值。
	PressureRSSBytes int64
	CriticalRSSBytes int64
	// PressureCPUPercent / CriticalCPUPercent 单核 CPU 平均占用阈值（%）。
	PressureCPUPercent float64
	CriticalCPUPercent float64
	// MaxWorkers 并发深度检查 Worker 上限。
	MaxWorkers int
	// NormalScanBudget / PressureScanBudget 不同模式下的 /proc 扫描时间预算。
	NormalScanBudget   time.Duration
	PressureScanBudget time.Duration
	// MaxMemoryMB / MaxMemoryPercent Agent 内存绝对上限与主机内存比例上限（取更严格者）。
	MaxMemoryMB      int
	MaxMemoryPercent float64
	// NormalDeepProcs / PressureDeepProcs 不同模式下单轮服务进程深检上限。
	NormalDeepProcs   int
	PressureDeepProcs int
	// EnterStreak 连续多少次采样超限才进入降级；RecoverStreak 连续多少次正常才恢复（滞回）。
	EnterStreak   int
	RecoverStreak int
}

// DefaultResourceLimits 返回默认资源预算。
// 初始工程目标为常驻内存 30~50MB、正常 CPU <1% 单核；压力阈值留出余量，避免短时抖动误降级。
func DefaultResourceLimits() ResourceLimits {
	return ResourceLimits{
		PressureRSSBytes:   120 << 20,
		CriticalRSSBytes:   200 << 20,
		PressureCPUPercent: 5,
		CriticalCPUPercent: 12,
		MaxWorkers:         2,
		NormalScanBudget:   150 * time.Millisecond,
		PressureScanBudget: 40 * time.Millisecond,
		MaxMemoryMB:        128,
		MaxMemoryPercent:   2,
		NormalDeepProcs:    64,
		PressureDeepProcs:  16,
		EnterStreak:        3,
		RecoverStreak:      6,
	}
}

// ResourceManager 统一管理 Agent 自身 CPU/内存、队列积压、扫描耗时与监控模式。
// 所有采集模块通过 AllowDeepScan / ScanBudget 获取预算，不允许自行无限增加并发或扫描频率。
type ResourceManager struct {
	mu         sync.Mutex
	root       *fsutil.Root
	limits     ResourceLimits
	mode       MonitorMode
	enter      int
	recover    int
	prevCPU    uint64
	prevUser   uint64
	prevSystem uint64
	prevAt     time.Time
	prevIO     fsutil.IOStats
	effLimit   int64 // 有效内存上限（结合配置与主机可用内存）
	last       *model.PerfStatus
	degraded   int64
	recoveries int64
	enabled    bool
	nice       int
}

// NewResourceManager 创建资源管理器。enabled=false 时始终处于 NORMAL 且只做只读指标采集。
// 在 Linux 实时根模式下启用低调度优先级（nice=10），业务优先于监控进程。
func NewResourceManager(root *fsutil.Root, limits ResourceLimits, enabled bool) *ResourceManager {
	if limits.PressureRSSBytes <= 0 {
		limits = DefaultResourceLimits()
	}
	nice := 0
	if enabled && root != nil && root.IsLive() {
		nice = setAgentLowPriority()
	}
	return &ResourceManager{
		root:    root,
		limits:  limits,
		mode:    ModeNormal,
		enabled: enabled,
		nice:    nice,
	}
}

// SampleProfile 补充本轮覆盖率、单轮最长耗时与高危可靠性统计。
type SampleProfile struct {
	Coverage      *model.ProcCoverage
	MaxScanMS     int64
	WALPending    int
	WALFailed     int64
	HighEnqueued  int64
	HighPersisted int64
	HighReported  int64
	HighAcked     int64
	HighLost      int64
	LowLost       int64
}

// Sample 采集一次自身指标并更新三态模式（带滞回）。
// queueLen/queueCap 来自事件队列；auditBacklog/auditLost 来自内核 audit（不可用时为 0）。
func (rm *ResourceManager) Sample(now time.Time, queueLen, queueCap int, queueDropped int64, auditBacklog, auditLost int64, scanDur time.Duration, scanCount int, deepSkipped int64) *model.PerfStatus {
	return rm.SampleWithProfile(now, queueLen, queueCap, queueDropped, auditBacklog, auditLost, scanDur, scanCount, deepSkipped, SampleProfile{})
}

// SampleWithProfile 同 Sample，并附带本轮扫描覆盖率与高危可靠性统计。
func (rm *ResourceManager) SampleWithProfile(now time.Time, queueLen, queueCap int, queueDropped int64, auditBacklog, auditLost int64, scanDur time.Duration, scanCount int, deepSkipped int64, profile SampleProfile) *model.PerfStatus {
	if rm == nil {
		return nil
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	cpu, userCPU, sysCPU := rm.sampleCPU(now)
	rss := readSelfRSS(rm.root)
	pressureRSS, criticalRSS, effLimit := rm.effectiveRSSLimits()
	rm.effLimit = effLimit
	backlog, limit, kernelLost := readAuditKernelStats(rm.root)
	if auditLost > 0 {
		kernelLost += auditLost
	}
	ioNow := fsutil.SnapshotIO()
	ioDelta := fsutil.IOStats{
		BytesRead:     ioNow.BytesRead - rm.prevIO.BytesRead,
		ReadCalls:     ioNow.ReadCalls - rm.prevIO.ReadCalls,
		ReadlinkCalls: ioNow.ReadlinkCalls - rm.prevIO.ReadlinkCalls,
		MapsReads:     ioNow.MapsReads - rm.prevIO.MapsReads,
		FDReads:       ioNow.FDReads - rm.prevIO.FDReads,
	}
	rm.prevIO = ioNow

	st := &model.PerfStatus{
		Mode:                  string(rm.mode),
		AgentCPUPercent:       cpu,
		AgentUserCPUPercent:   userCPU,
		AgentSystemCPUPercent: sysCPU,
		AgentMemoryRSSBytes:   rss,
		AgentMemoryLimitBytes: effLimit,
		AgentGoroutines:       runtime.NumGoroutine(),
		AgentNice:             rm.nice,
		MaxWorkers:            rm.limits.MaxWorkers,
		QueueLength:           queueLen,
		QueueCapacity:         queueCap,
		QueueDropped:          queueDropped,
		SpoolDropped:          SpoolDropped(),
		WALPending:            profile.WALPending,
		WALPersistFailed:      profile.WALFailed,
		HighEventEnqueued:     profile.HighEnqueued,
		HighEventPersisted:    profile.HighPersisted,
		HighEventReported:     profile.HighReported,
		HighEventAcked:        profile.HighAcked,
		HighEventLost:         profile.HighLost,
		LowEventLost:          profile.LowLost,
		AuditBacklog:          backlog,
		AuditBacklogLimit:     limit,
		AuditLost:             kernelLost,
		ProcScanDurationMS:    scanDur.Milliseconds(),
		ProcScanMaxMS:         profile.MaxScanMS,
		ProcScanCount:         scanCount,
		DeepScanSkipped:       deepSkipped,
		ProcfsBytesRead:       ioDelta.BytesRead,
		ProcfsReadCalls:       ioDelta.ReadCalls,
		ProcfsReadlinkCalls:   ioDelta.ReadlinkCalls,
		ProcMapsReads:         ioDelta.MapsReads,
		ProcFDReads:           ioDelta.FDReads,
		ProcCoverage:          profile.Coverage,
	}

	if !rm.enabled {
		st.Mode = string(ModeNormal)
		rm.last = st
		return st
	}

	// 判定压力等级：CPU / 有效内存 RSS / 队列接近满载 / 扫描耗时超预算。
	queuePressure := queueCap > 0 && queueLen*4 >= queueCap*3
	scanPressure := scanDur > rm.limits.NormalScanBudget*2
	critical := rss >= criticalRSS || cpu >= rm.limits.CriticalCPUPercent || (queueCap > 0 && queueLen >= queueCap)
	pressure := rss >= pressureRSS || cpu >= rm.limits.PressureCPUPercent || queuePressure || scanPressure

	prev := rm.mode
	switch {
	case critical:
		rm.enter++
		rm.recover = 0
		if rm.enter >= rm.limits.EnterStreak {
			rm.mode = ModeCritical
		} else if rm.mode == ModeNormal {
			rm.mode = ModePressure
		}
	case pressure:
		rm.enter++
		rm.recover = 0
		if rm.enter >= rm.limits.EnterStreak {
			rm.mode = ModePressure
		}
	default:
		rm.enter = 0
		if rm.mode != ModeNormal {
			rm.recover++
			// 恢复时逐步降级：critical → pressure → normal，避免瞬间启动大量积压任务。
			if rm.recover >= rm.limits.RecoverStreak {
				if rm.mode == ModeCritical {
					rm.mode = ModePressure
				} else {
					rm.mode = ModeNormal
				}
				rm.recover = 0
			}
		}
	}
	if rm.mode != prev {
		if rm.mode == ModeNormal {
			rm.recoveries++
		} else {
			rm.degraded++
		}
	}
	st.Mode = string(rm.mode)
	if rm.mode != ModeNormal {
		st.DegradeReason = rm.degradeReason(rss, cpu, queueLen, queueCap, scanDur)
	}
	rm.last = st
	return st
}

func (rm *ResourceManager) degradeReason(rss int64, cpu float64, queueLen, queueCap int, scanDur time.Duration) string {
	var parts []string
	pressureRSS, _, _ := rm.effectiveRSSLimits()
	if rss >= pressureRSS {
		parts = append(parts, "Agent RSS 超限")
	}
	if cpu >= rm.limits.PressureCPUPercent {
		parts = append(parts, "Agent CPU 超限")
	}
	if queueCap > 0 && queueLen*4 >= queueCap*3 {
		parts = append(parts, "事件队列积压")
	}
	if scanDur > rm.limits.NormalScanBudget*2 {
		parts = append(parts, "扫描耗时超预算")
	}
	if len(parts) == 0 {
		return "资源压力保护"
	}
	return "资源压力：" + strings.Join(parts, "、") + "；暂停非关键深度检查，保留核心事件采集"
}

// Mode 返回当前监控模式。
func (rm *ResourceManager) Mode() MonitorMode {
	if rm == nil {
		return ModeNormal
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return rm.mode
}

// Last 返回最近一次采样结果。
func (rm *ResourceManager) Last() *model.PerfStatus {
	if rm == nil {
		return nil
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return rm.last
}

// AllowDeepScan 是否允许 maps/fd/fdinfo 深度检查；
// NORMAL/PRESSURE 允许（PRESSURE 使用更小预算与更低频率），CRITICAL 暂停。
func (rm *ResourceManager) AllowDeepScan() bool {
	return rm.Mode() != ModeCritical
}

// ScanBudget 返回当前模式允许的 /proc 扫描预算。
func (rm *ResourceManager) ScanBudget() *behavior.ScanBudget {
	if rm == nil {
		return behavior.NewScanBudget(behavior.DefaultScanBudget, 0)
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if rm.mode == ModeNormal {
		return behavior.NewScanBudget(rm.limits.NormalScanBudget, behavior.DefaultMaxProcs)
	}
	return behavior.NewScanBudget(rm.limits.PressureScanBudget, behavior.DefaultMaxProcs/2)
}

// DeepMaxProcs 返回当前模式每轮允许的服务进程深检上限。
func (rm *ResourceManager) DeepMaxProcs() int {
	if rm == nil {
		return behavior.DefaultProcStateOptions().MaxProcs
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if rm.mode == ModeNormal {
		return rm.limits.NormalDeepProcs
	}
	return rm.limits.PressureDeepProcs
}

// MaxWorkers 返回当前模式允许的并发深检 worker 数（至少 1）。
// NORMAL 使用配置上限（默认 2）；PRESSURE/CRITICAL 自动减半并至少保留 1，
// 避免压力下并发扫描进一步抢占业务 CPU/IO。
func (rm *ResourceManager) MaxWorkers() int {
	if rm == nil {
		return 1
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	n := rm.limits.MaxWorkers
	if n <= 0 {
		n = 1
	}
	if rm.mode != ModeNormal {
		n = n / 2
		if n < 1 {
			n = 1
		}
	}
	return n
}

// effectiveRSSLimits 结合配置 RSS 阈值、max_memory_mb、max_memory_percent 与主机可用内存，
// 返回更严格的压力/严重阈值及有效内存上限。调用方需持有 rm.mu。
func (rm *ResourceManager) effectiveRSSLimits() (pressureRSS, criticalRSS, effectiveMax int64) {
	pressureRSS = rm.limits.PressureRSSBytes
	criticalRSS = rm.limits.CriticalRSSBytes
	effectiveMax = criticalRSS
	if effectiveMax <= 0 {
		effectiveMax = 128 << 20
	}
	total, avail := readHostMemory(rm.root)
	if total > 0 && rm.limits.MaxMemoryPercent > 0 {
		pct := int64(float64(total) * rm.limits.MaxMemoryPercent / 100.0)
		if pct > 0 && pct < effectiveMax {
			effectiveMax = pct
		}
	}
	if rm.limits.MaxMemoryMB > 0 {
		abs := int64(rm.limits.MaxMemoryMB) << 20
		if abs < effectiveMax {
			effectiveMax = abs
		}
	}
	if avail > 0 {
		// 可用内存保护：Agent 内存上限不超过当前可用内存的 1/4。
		availCap := avail / 4
		if availCap > 0 && availCap < effectiveMax {
			effectiveMax = availCap
		}
	}
	criticalRSS = effectiveMax
	pressureRSS = effectiveMax * 6 / 10
	if pressureRSS < 1<<20 {
		pressureRSS = 1 << 20
	}
	if criticalRSS <= pressureRSS {
		criticalRSS = pressureRSS + (1 << 20)
	}
	return pressureRSS, criticalRSS, effectiveMax
}

// DegradedTotal / RecoveryTotal 返回累计降级与恢复次数。
func (rm *ResourceManager) DegradedTotal() (degraded, recoveries int64) {
	if rm == nil {
		return 0, 0
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return rm.degraded, rm.recoveries
}

// sampleCPU 通过 /proc/self/stat 计算 Agent 自身用户态/系统态/合计单核 CPU 百分比（Linux 下有效）。
func (rm *ResourceManager) sampleCPU(now time.Time) (total, user, system float64) {
	if rm.root == nil || !rm.root.Exists("/proc/self/stat") {
		return 0, 0, 0
	}
	st, err := rm.root.ReadString("/proc/self/stat")
	if err != nil {
		return 0, 0, 0
	}
	rb := strings.LastIndex(st, ")")
	if rb < 0 {
		return 0, 0, 0
	}
	fields := strings.Fields(st[rb+1:])
	if len(fields) < 13 {
		return 0, 0, 0
	}
	utime, e1 := strconv.ParseUint(fields[11], 10, 64)
	stime, e2 := strconv.ParseUint(fields[12], 10, 64)
	if e1 != nil || e2 != nil {
		return 0, 0, 0
	}
	cur := utime + stime
	defer func() {
		rm.prevCPU, rm.prevUser, rm.prevSystem, rm.prevAt = cur, utime, stime, now
	}()
	if rm.prevAt.IsZero() || now.Sub(rm.prevAt) <= 0 {
		return 0, 0, 0
	}
	// Linux USER_HZ 常量为 100 ticks/s。
	elapsed := now.Sub(rm.prevAt).Seconds()
	toPct := func(delta uint64) float64 {
		p := float64(delta) / 100.0 / elapsed * 100.0
		if p < 0 {
			return 0
		}
		return p
	}
	u := toPct(utime - rm.prevUser)
	s := toPct(stime - rm.prevSystem)
	return toPct(cur - rm.prevCPU), u, s
}

// readHostMemory 读取 /proc/meminfo 的 MemTotal / MemAvailable（字节）。
func readHostMemory(root *fsutil.Root) (total, avail int64) {
	if root == nil || !root.Exists("/proc/meminfo") {
		return 0, 0
	}
	lines, err := root.ReadLines("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	for _, l := range lines {
		fs := strings.Fields(l)
		if len(fs) < 2 {
			continue
		}
		kb, err := strconv.ParseInt(fs[1], 10, 64)
		if err != nil {
			continue
		}
		switch strings.TrimSuffix(fs[0], ":") {
		case "MemTotal":
			total = kb * 1024
		case "MemAvailable":
			avail = kb * 1024
		case "MemFree":
			if avail == 0 {
				avail = kb * 1024
			}
		}
	}
	return total, avail
}

// EvaluateCollectHealth 汇总采集可信度分级：
// healthy / partial / degraded / overloaded / unavailable。
// 原则：没有发现异常，不代表没有异常，也可能是监控没有采集到。
func EvaluateCollectHealth(cs *model.CollectStatus, perf *model.PerfStatus, scanTruncated, deepSkippedThisRound bool) (string, []string) {
	if cs == nil {
		return model.HealthUnavailable, []string{"采集状态缺失"}
	}
	finish := func(health string, reasons []string) (string, []string) {
		cs.Health = health
		cs.HealthReasons = reasons
		return health, reasons
	}
	var reasons []string
	for _, src := range []struct {
		name string
		st   model.SourceStatus
	}{
		{"进程采集", cs.ProcessSource},
		{"文件采集", cs.FileSource},
		{"网络采集", cs.NetworkSource},
		{"audit 采集", cs.AuditSource},
	} {
		if src.st.State == "unavailable" {
			reasons = append(reasons, src.name+"不可用"+reasonSuffix(src.st.Reason))
		}
	}
	if cs.ProcessSource.State == "unavailable" {
		return finish(model.HealthUnavailable, reasons)
	}
	if perf != nil && perf.Mode == string(ModeCritical) {
		reasons = append(reasons, "严重资源压力：已暂停非关键深度检查，仅保留核心事件采集")
		return finish(model.HealthOverloaded, reasons)
	}
	if cs.Degraded || cs.ProcessSource.State == "degraded" || (perf != nil && perf.Mode == string(ModePressure)) {
		if perf != nil && perf.DegradeReason != "" {
			reasons = append(reasons, perf.DegradeReason)
		}
		if len(reasons) == 0 {
			reasons = append(reasons, "重要采集源降级")
		}
		return finish(model.HealthDegraded, reasons)
	}
	if scanTruncated {
		reasons = append(reasons, "本轮 /proc 扫描触达时间/条目预算，部分进程未纳入本轮快照")
	}
	if deepSkippedThisRound {
		reasons = append(reasons, "本轮跳过服务进程 maps/fd 深度检查")
	}
	if cs.LostEvents > 0 {
		reasons = append(reasons, "audit 日志轮转存在缺口")
	}
	if cs.AuditIncompleteEvents > 0 || cs.AuditEvictedEvents > 0 {
		reasons = append(reasons, "audit 存在未完整组装事件（超时/缓存淘汰），已按不完整证据标记")
	}
	if perf != nil {
		if perf.QueueDropped > 0 {
			reasons = append(reasons, "Agent 有界队列丢弃普通事件（高危事件优先保留）")
		}
		if perf.AuditLost > 0 {
			reasons = append(reasons, "Linux 内核 audit 事件丢失")
		}
		if perf.SpoolDropped > 0 {
			reasons = append(reasons, "本地 spool 容量保护已淘汰/拒绝事件")
		}
		if perf.WALPersistFailed > 0 || perf.HighEventLost > 0 {
			reasons = append(reasons, "高危事件 WAL 持久化失败（未提交对应 audit 游标，需人工核查）")
		}
	}
	for _, src := range []struct {
		name string
		st   model.SourceStatus
	}{
		{"文件采集", cs.FileSource},
		{"网络采集", cs.NetworkSource},
		{"audit 采集", cs.AuditSource},
	} {
		if src.st.State == "partial" {
			reasons = append(reasons, src.name+"部分不可用"+reasonSuffix(src.st.Reason))
		}
	}
	if len(reasons) > 0 {
		return finish(model.HealthPartial, reasons)
	}
	return finish(model.HealthHealthy, nil)
}

func reasonSuffix(reason string) string {
	if reason == "" {
		return ""
	}
	return "：" + reason
}

// readSelfRSS 读取 /proc/self/status 的 VmRSS（字节）；非 Linux 或不可读返回 0。
func readSelfRSS(root *fsutil.Root) int64 {
	if root == nil || !root.Exists("/proc/self/status") {
		return 0
	}
	lines, err := root.ReadLines("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "VmRSS:") {
			continue
		}
		fs := strings.Fields(strings.TrimPrefix(l, "VmRSS:"))
		if len(fs) > 0 {
			if kb, err := strconv.ParseInt(fs[0], 10, 64); err == nil {
				return kb * 1024
			}
		}
	}
	return 0
}

// readAuditKernelStats 读取内核 audit backlog / backlog_limit / audit_lost
// （区分 Linux 内核事件丢失与 Agent 自身队列丢弃）。
func readAuditKernelStats(root *fsutil.Root) (backlog, limit, lost int64) {
	if root == nil || !root.IsLive() {
		return 0, 0, 0
	}
	if b, err := root.ReadString("/proc/sys/kernel/audit_backlog"); err == nil {
		backlog, _ = strconv.ParseInt(strings.TrimSpace(b), 10, 64)
	}
	if l, err := root.ReadString("/proc/sys/kernel/audit_backlog_limit"); err == nil {
		limit, _ = strconv.ParseInt(strings.TrimSpace(l), 10, 64)
	}
	if v, err := root.ReadString("/proc/sys/kernel/audit_lost"); err == nil {
		lost, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	}
	return backlog, limit, lost
}
