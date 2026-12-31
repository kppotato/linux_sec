package agent

import (
	"fmt"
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
	// 宿主机压力阈值：Agent 自身占用不高但宿主机 CPU/I/O 繁忙时也应主动降级。
	PressureHostCPUPercent    float64
	CriticalHostCPUPercent    float64
	PressureHostIOWaitPercent float64
	CriticalHostIOWaitPercent float64
	PressureHostPSIAvg10      float64 // /proc/pressure/{cpu,io} some avg10
	CriticalHostPSIAvg10      float64
	// 宿主机可用内存占比阈值：MemAvailable/MemTotal <= 阈值时视为宿主机内存压力。
	PressureHostMemAvailPercent float64
	CriticalHostMemAvailPercent float64
	// EnterStreak 连续多少次采样超限才进入降级；RecoverStreak 连续多少次正常才恢复（滞回）。
	EnterStreak   int
	RecoverStreak int
}

// DefaultResourceLimits 返回默认资源预算。
// 初始工程目标为常驻内存 30~50MB、正常 CPU <1% 单核；压力阈值留出余量，避免短时抖动误降级。
func DefaultResourceLimits() ResourceLimits {
	return ResourceLimits{
		PressureRSSBytes:            120 << 20,
		CriticalRSSBytes:            200 << 20,
		PressureCPUPercent:          5,
		CriticalCPUPercent:          12,
		MaxWorkers:                  2,
		NormalScanBudget:            150 * time.Millisecond,
		PressureScanBudget:          40 * time.Millisecond,
		MaxMemoryMB:                 128,
		MaxMemoryPercent:            2,
		NormalDeepProcs:             64,
		PressureDeepProcs:           16,
		PressureHostCPUPercent:      85,
		CriticalHostCPUPercent:      95,
		PressureHostIOWaitPercent:   20,
		CriticalHostIOWaitPercent:   40,
		PressureHostPSIAvg10:        30,
		CriticalHostPSIAvg10:        60,
		PressureHostMemAvailPercent: 10,
		CriticalHostMemAvailPercent: 5,
		EnterStreak:                 3,
		RecoverStreak:               6,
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
	prevHost   hostCPUSample
	prevHostAt time.Time
	prevCG     cgroupThrottle
	prevDiskW  uint64
	effLimit   int64 // 有效内存上限（结合配置与主机可用内存）
	last       *model.PerfStatus
	degraded   int64
	recoveries int64
	// degradedSince 进入非 normal 模式的起始时间（0 表示当前正常），用于上报资源降级持续时间。
	degradedSince time.Time
	enabled       bool
	nice          int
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
	Coverage            *model.ProcCoverage
	MaxScanMS           int64
	WALPending          int
	WALMaxPending       int
	WALBytes            int64
	WALOldestWaitSec    int64
	WALFailed           int64
	WALWriteFailed      int64
	WALReadFailed       int64
	WALCorrupted        int64
	WALQuarantined      int64
	WALQuarantineFailed int64
	WALIndexFailed      int64
	WALSyncFailed       int64
	WALAckSyncFailed    int64
	WALMissing          int64
	WALOversized        int64
	WALCleanupUncertain bool
	WALCleanupFailedAt  time.Time
	WALCleanupSuccessAt time.Time
	WALRetry            int64
	WALCapacityPct      float64
	WALNearFull         bool
	HighEnqueued        int64
	HighPersisted       int64
	HighReported        int64
	HighAcked           int64
	HighLost            int64
	LowLost             int64
	// 统一后台任务调度统计（延迟任务数、后台读取字节与耗时）。
	QuarantineCooldownFS           int
	QuarantineCooldownEvictions    int64
	QuarantineCooldownCapacity     int
	QuarantineCooldownActive       int
	QuarantineCooldownRecent5M     int64
	QuarantineCooldownLastEviction time.Time
	BackgroundDeferredTasks        int64
	BackgroundTimeoutTasks         int64
	BackgroundInFlightTasks        int
	BackgroundMaxTaskDurationMS    int64
	BackgroundCrossGenerationTasks int64
	BackgroundReadBytes            int64
	BackgroundDurationMS           int64
	AuditLogGapBytes               int64
	AuditLostDelta                 int64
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
	host := rm.sampleHostLocked(now)
	overhead := 0.0
	if n := runtime.NumCPU(); n > 0 {
		overhead = cpu / (100 * float64(n))
	}
	backlog, limit, kernelLost := readAuditKernelStatsFn(rm.root)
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

	spUncertain, spFailAt, spSuccAt := spoolCleanupStatus()
	cleanupUncertain := spUncertain || profile.WALCleanupUncertain
	cleanupFailAt := laterTime(spFailAt, profile.WALCleanupFailedAt)
	cleanupSuccAt := laterTime(spSuccAt, profile.WALCleanupSuccessAt)
	st := &model.PerfStatus{
		Mode:                            string(rm.mode),
		AgentCPUPercent:                 cpu,
		AgentUserCPUPercent:             userCPU,
		AgentSystemCPUPercent:           sysCPU,
		AgentMemoryRSSBytes:             rss,
		AgentMemoryLimitBytes:           effLimit,
		AgentGoroutines:                 runtime.NumGoroutine(),
		AgentNice:                       rm.nice,
		MaxWorkers:                      rm.limits.MaxWorkers,
		QueueLength:                     queueLen,
		QueueCapacity:                   queueCap,
		QueueDropped:                    queueDropped,
		SpoolDropped:                    SpoolDropped(),
		SpoolHighDropped:                SpoolHighDropped(),
		SpoolQuarantined:                SpoolQuarantined(),
		SpoolQuarantineFailed:           SpoolQuarantineFailed(),
		SpoolDeleteSyncFailed:           SpoolDeleteSyncFailed(),
		SpoolMissing:                    SpoolMissing(),
		SpoolOversized:                  SpoolOversized(),
		QuarantineAtomicMoveUnsupported: QuarantineAtomicMoveUnsupported(),
		QuarantineMoveErrors:            quarantineMoveErrorBreakdown(),
		QuarantineCooldownFS:            profile.QuarantineCooldownFS,
		QuarantineCooldownEvictions:     profile.QuarantineCooldownEvictions,
		QuarantineCooldownCapacity:      profile.QuarantineCooldownCapacity,
		QuarantineCooldownActive:        profile.QuarantineCooldownActive,
		QuarantineCooldownRecent5M:      profile.QuarantineCooldownRecent5M,
		QuarantineCooldownLastEviction:  profile.QuarantineCooldownLastEviction,
		BackgroundDeferredTasks:         profile.BackgroundDeferredTasks,
		BackgroundTimeoutTasks:          profile.BackgroundTimeoutTasks,
		BackgroundInFlightTasks:         profile.BackgroundInFlightTasks,
		BackgroundMaxTaskDurationMS:     profile.BackgroundMaxTaskDurationMS,
		BackgroundCrossGenerationTasks:  profile.BackgroundCrossGenerationTasks,
		BackgroundReadBytes:             profile.BackgroundReadBytes,
		BackgroundDurationMS:            profile.BackgroundDurationMS,
		WALPending:                      profile.WALPending,
		WALMaxPending:                   profile.WALMaxPending,
		WALBytes:                        profile.WALBytes,
		WALOldestWaitSec:                profile.WALOldestWaitSec,
		WALPersistFailed:                profile.WALFailed,
		WALWriteFailed:                  profile.WALWriteFailed,
		WALReadFailed:                   profile.WALReadFailed,
		WALCorrupted:                    profile.WALCorrupted,
		WALQuarantined:                  profile.WALQuarantined,
		WALQuarantineFailed:             profile.WALQuarantineFailed,
		WALIndexFailed:                  profile.WALIndexFailed,
		WALSyncFailed:                   profile.WALSyncFailed,
		WALMissing:                      profile.WALMissing,
		WALOversized:                    profile.WALOversized,
		WALRetry:                        profile.WALRetry,
		WALCapacityPercent:              profile.WALCapacityPct,
		WALNearFull:                     profile.WALNearFull,
		HighEventEnqueued:               profile.HighEnqueued,
		HighEventPersisted:              profile.HighPersisted,
		HighEventReported:               profile.HighReported,
		HighEventAcked:                  profile.HighAcked,
		HighEventLost:                   profile.HighLost,
		LowEventLost:                    profile.LowLost,
		AuditBacklog:                    backlog,
		AuditBacklogLimit:               limit,
		AuditLost:                       kernelLost,
		AuditLostDelta:                  profile.AuditLostDelta,
		AuditLogGapBytes:                profile.AuditLogGapBytes,
		ProcScanDurationMS:              scanDur.Milliseconds(),
		ProcScanMaxMS:                   profile.MaxScanMS,
		ProcScanCount:                   scanCount,
		DeepScanSkipped:                 deepSkipped,
		ProcfsBytesRead:                 ioDelta.BytesRead,
		ProcfsReadCalls:                 ioDelta.ReadCalls,
		ProcfsReadlinkCalls:             ioDelta.ReadlinkCalls,
		ProcMapsReads:                   ioDelta.MapsReads,
		ProcFDReads:                     ioDelta.FDReads,
		ProcCoverage:                    profile.Coverage,
		MonitorOverheadRatio:            overhead,
		HostCPUPercent:                  host.CPUPercent,
		HostIOWaitPercent:               host.IOWaitPercent,
		HostMemAvailablePercent:         host.MemAvailPercent,
		HostPressureCPUAvg10:            host.PSICPU,
		HostPressureIOAvg10:             host.PSIIO,
		CgroupCPUThrottledPercent:       host.CgroupThrottledPercent,
		AgentDiskWriteBytes:             host.DiskWriteBytes,
		DeliveryCleanupUncertain:        cleanupUncertain,
		LastCleanupSyncFailedAt:         cleanupFailAt,
		LastCleanupSyncSuccessAt:        cleanupSuccAt,
	}

	if !rm.enabled {
		st.Mode = string(ModeNormal)
		rm.last = st
		return st
	}

	// 判定压力等级：Agent 自身 CPU/RSS、队列/扫描耗时，以及宿主机 CPU/I/O 竞争。
	queuePressure := queueCap > 0 && queueLen*4 >= queueCap*3
	scanPressure := scanDur > rm.limits.NormalScanBudget*2
	hostPressure := hostExceeded(host, rm.limits.PressureHostCPUPercent, rm.limits.PressureHostIOWaitPercent, rm.limits.PressureHostPSIAvg10) ||
		hostMemLow(host, rm.limits.PressureHostMemAvailPercent)
	hostCritical := hostExceeded(host, rm.limits.CriticalHostCPUPercent, rm.limits.CriticalHostIOWaitPercent, rm.limits.CriticalHostPSIAvg10) ||
		hostMemLow(host, rm.limits.CriticalHostMemAvailPercent)
	critical := rss >= criticalRSS || cpu >= rm.limits.CriticalCPUPercent || (queueCap > 0 && queueLen >= queueCap) || hostCritical
	pressure := rss >= pressureRSS || cpu >= rm.limits.PressureCPUPercent || queuePressure || scanPressure || hostPressure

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
			rm.degradedSince = time.Time{}
		} else {
			rm.degraded++
			if prev == ModeNormal || rm.degradedSince.IsZero() {
				rm.degradedSince = now
			}
		}
	}
	st.Mode = string(rm.mode)
	if rm.mode != ModeNormal {
		st.DegradeReason = rm.degradeReason(rss, cpu, queueLen, queueCap, scanDur, host)
	}
	rm.last = st
	return st
}

// laterTime 返回两个时间中较晚的非零值。
func laterTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (rm *ResourceManager) degradeReason(rss int64, cpu float64, queueLen, queueCap int, scanDur time.Duration, host hostSample) string {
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
	if host.CPUPercent > 0 && host.CPUPercent >= rm.limits.PressureHostCPUPercent {
		parts = append(parts, "宿主机 CPU 繁忙")
	}
	if host.IOWaitPercent > 0 && host.IOWaitPercent >= rm.limits.PressureHostIOWaitPercent {
		parts = append(parts, "宿主机 I/O 等待升高")
	}
	if host.PSICPU > 0 && host.PSICPU >= rm.limits.PressureHostPSIAvg10 {
		parts = append(parts, "宿主机 CPU 竞争压力(PSI)")
	}
	if host.PSIIO > 0 && host.PSIIO >= rm.limits.PressureHostPSIAvg10 {
		parts = append(parts, "宿主机 I/O 竞争压力(PSI)")
	}
	if host.HasMem && rm.limits.PressureHostMemAvailPercent > 0 && host.MemAvailPercent <= rm.limits.PressureHostMemAvailPercent {
		parts = append(parts, "宿主机可用内存不足")
	}
	if host.CgroupThrottledPercent > 0 {
		parts = append(parts, "cgroup CPU 限流")
	}
	if len(parts) == 0 {
		return "资源压力保护"
	}
	return "资源压力：" + strings.Join(parts, "、") + "；保留核心事件采集与高危事件持久化，降低非关键扫描频率"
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

// effectiveRSSLimits 统一 RSS 配置语义：
//   - max_memory_mb / max_memory_percent / 可用内存 1/4：Agent 内存硬上限，取最严格者；
//   - pressure_rss_mb：进入 pressure 的阈值（不超过硬上限）；
//   - critical_rss_mb：进入 critical 的阈值（不超过硬上限）。
//
// 返回值中的 pressureRSS 保证严格小于 criticalRSS，便于按等级逐级降级。调用方需持有 rm.mu。
func (rm *ResourceManager) effectiveRSSLimits() (pressureRSS, criticalRSS, effectiveMax int64) {
	pressureCfg := rm.limits.PressureRSSBytes
	criticalCfg := rm.limits.CriticalRSSBytes
	if criticalCfg <= 0 {
		criticalCfg = 128 << 20
	}
	if pressureCfg <= 0 {
		pressureCfg = criticalCfg * 6 / 10
	}
	hard := int64(0)
	setHard := func(v int64) {
		if v > 0 && (hard == 0 || v < hard) {
			hard = v
		}
	}
	if rm.limits.MaxMemoryMB > 0 {
		setHard(int64(rm.limits.MaxMemoryMB) << 20)
	}
	total, avail := readHostMemory(rm.root)
	if total > 0 && rm.limits.MaxMemoryPercent > 0 {
		setHard(int64(float64(total) * rm.limits.MaxMemoryPercent / 100.0))
	}
	if avail > 0 {
		setHard(avail / 4)
	}
	effectiveMax = criticalCfg
	if hard > 0 && hard < effectiveMax {
		effectiveMax = hard
	}
	criticalRSS = criticalCfg
	if criticalRSS > effectiveMax {
		criticalRSS = effectiveMax
	}
	pressureRSS = pressureCfg
	if pressureRSS > criticalRSS {
		pressureRSS = criticalRSS
	}
	if pressureRSS >= criticalRSS {
		if criticalRSS > 1<<20 {
			pressureRSS = criticalRSS - 1<<20
		} else if criticalRSS > 1 {
			pressureRSS = criticalRSS - 1
		}
	}
	return pressureRSS, criticalRSS, effectiveMax
}

// EffectiveRSSLimits 返回实际生效的压力阈值、严重阈值与内存硬上限（字节），供启动日志与测试使用。
func (rm *ResourceManager) EffectiveRSSLimits() (pressureRSS, criticalRSS, effectiveMax int64) {
	if rm == nil {
		return 0, 0, 0
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return rm.effectiveRSSLimits()
}

// DegradedSince 返回当前资源降级（pressure/critical）的起始时间；正常模式返回零值。
func (rm *ResourceManager) DegradedSince() time.Time {
	if rm == nil {
		return time.Time{}
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return rm.degradedSince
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
	confidence := model.ConfidenceComplete
	finish := func(health string, reasons []string) (string, []string) {
		cs.Health = health
		cs.HealthReasons = reasons
		cs.Confidence = confidence
		return health, reasons
	}
	var reasons []string
	seqFailed := cs.AgentHealth != nil && cs.AgentHealth.IncidentSeqState == "sequence_persistence_failed"
	if seqFailed {
		reasons = append(reasons, "sequence_persistence_failed：Agent 上报批次序号持久化失败，已暂停新批次上报（避免重启后序号复用），修复持久化前序号完整性无法保证")
	}
	batchFailed := false
	if cs.AgentHealth != nil {
		switch cs.AgentHealth.IncidentBatchState {
		case "content_persist_failed", "uncertain":
			batchFailed = true
			reasons = append(reasons, "incident_batch_"+cs.AgentHealth.IncidentBatchState+"：Agent 入侵节点批次序号/报告内容未能可靠持久化或状态不确定，批次完整性无法保证")
		}
		if cs.AgentHealth.IncidentBatchLocked {
			batchFailed = true
			reasons = append(reasons, "incident_batch_locked：Pending Batch 损坏或实例冲突，已锁定批次完整性状态并禁止创建新批次，需人工核对恢复")
		}
		if cs.AgentHealth.IncidentSeqInstanceReset {
			reasons = append(reasons, "incident_instance_reset：未找到上报序号状态文件，已生成新实例（若为首次安装可忽略；否则请核对 Spool 与历史序号空间）")
		}
	}
	integrityFailed := seqFailed || batchFailed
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
		confidence = model.ConfidenceSourceUnavailable
		return finish(model.HealthUnavailable, reasons)
	}
	if perf != nil && perf.Mode == string(ModeCritical) {
		confidence = model.ConfidenceBudgetSkipped
		if integrityFailed || perf.WALPersistFailed > 0 || perf.HighEventLost > 0 || perf.WALCorrupted > 0 || perf.WALIndexFailed > 0 || perf.WALQuarantineFailed > 0 || perf.SpoolHighDropped > 0 || perf.SpoolQuarantined > 0 || perf.SpoolQuarantineFailed > 0 {
			confidence = model.ConfidencePersistFailed
		}
		reasons = append(reasons, "严重资源压力：已暂停非关键深度检查，仅保留核心事件采集")
		return finish(model.HealthOverloaded, reasons)
	}
	if integrityFailed || cs.Degraded || cs.ProcessSource.State == "degraded" || (perf != nil && perf.Mode == string(ModePressure)) {
		confidence = model.ConfidenceBudgetSkipped
		if integrityFailed || (perf != nil && (perf.WALPersistFailed > 0 || perf.HighEventLost > 0 || perf.WALCorrupted > 0 || perf.WALIndexFailed > 0 || perf.WALQuarantineFailed > 0 || perf.SpoolHighDropped > 0 || perf.SpoolQuarantined > 0 || perf.SpoolQuarantineFailed > 0)) {
			confidence = model.ConfidencePersistFailed
		}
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
	if cs.Audit != nil {
		switch cs.Audit.State {
		case "tampered":
			reasons = append(reasons, "Audit 有效规则与必需清单不一致或存在过滤冲突（采集健康不可信）")
		case "unavailable":
			reasons = append(reasons, "Audit 内核状态/auditd/日志读取链路不可用")
		case "unknown":
			reasons = append(reasons, "无法确认 Audit 实际采集完整性")
		case "overloaded":
			reasons = append(reasons, "Audit backlog 或内核 lost 已达过载阈值")
		}
		if cs.Audit.ProbeState == "failed" {
			reasons = append(reasons, "Audit 受控端到端采集验证未通过: "+cs.Audit.ProbeReason)
		}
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
			reasons = append(reasons, "本地 spool 容量保护已淘汰/拒绝普通事件（高危事件不参与淘汰）")
		}
		if perf.SpoolHighDropped > 0 {
			reasons = append(reasons, "高危事件 spool 持久化失败（高危 spool 已满或目录同步失败，未删除旧高危证据，需人工核查）")
		}
		if perf.SpoolQuarantined > 0 {
			reasons = append(reasons, "spool 存在损坏/无法解析文件（已移入 quarantine 保留证据，需人工核查）")
		}
		if perf.SpoolQuarantineFailed > 0 {
			reasons = append(reasons, "spool 隔离操作失败（原文件保留可恢复状态，需人工核查）")
		}
		if perf.SpoolMissing > 0 || perf.WALMissing > 0 {
			reasons = append(reasons, "发现 WAL/spool 文件已不存在（外部删除/并发删除），已从索引移除并记录外部缺失")
		}
		if perf.SpoolOversized > 0 || perf.WALOversized > 0 {
			reasons = append(reasons, "发现超过单文件上限的异常 WAL/spool 文件（未读取内容，已直接隔离）")
		}
		if perf.QuarantineAtomicMoveUnsupported > 0 {
			reasons = append(reasons, "当前文件系统不支持原子 no-replace 隔离移动：隔离能力不可用，源文件保留并暂停重试冷却中（绝不使用有覆盖风险的 Rename）")
		}
		if perf.QuarantineCooldownRecent5M > 0 {
			reasons = append(reasons, fmt.Sprintf("最近 5 分钟隔离冷却缓存提前淘汰有效冷却项 %d 次（不代表文件系统已恢复；下次隔离重试若仍失败会重新建立冷却，需核查挂载点数量）", perf.QuarantineCooldownRecent5M))
		}
		if perf.DeliveryCleanupUncertain {
			reasons = append(reasons, "本地清理状态不确定（服务端已确认但删除后目录同步尚未成功，重启后可能重复上报，服务端需幂等）")
		}
		if perf.WALPersistFailed > 0 || perf.HighEventLost > 0 {
			reasons = append(reasons, "高危事件 WAL 持久化失败（未提交对应 audit 游标，需人工核查）")
		}
		if perf.WALReadFailed > 0 || perf.WALCorrupted > 0 || perf.WALQuarantined > 0 {
			reasons = append(reasons, "WAL 存在读取失败/损坏事件文件（已移入 quarantine 隔离并计数，原始证据保留，需人工核查）")
		}
		if perf.WALQuarantineFailed > 0 {
			reasons = append(reasons, "WAL 隔离操作失败（rename/目录 fsync/meta 写入未全部成功，原文件保留可恢复状态）")
		}
		if perf.WALIndexFailed > 0 {
			reasons = append(reasons, "WAL 索引初始化失败（未当作空 WAL，将持续重试扫描目录）")
		}
		if perf.WALSyncFailed > 0 {
			reasons = append(reasons, "WAL/spool 目录 fsync 失败（持久化结果未获保证）")
		}
		if perf.WALNearFull {
			reasons = append(reasons, "WAL 容量接近上限（不会删除已落盘高危证据，但新事件可能无法持久化）")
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
	if cs.Clock != nil {
		switch cs.Clock.State {
		case "unavailable":
			reasons = append(reasons, "无法读取单调时钟 /proc/uptime，事件时间可信度无法评估")
		case "jump_detected":
			reasons = append(reasons, "主机时钟检测到跳变，事件时间线仅作参考（需结合服务端接收时间与 Audit 原始时间）")
		case "future_event_time":
			reasons = append(reasons, "Audit 事件时间显著超前于本机时钟，事件时间线不可信")
		}
	}
	if cs.Audit != nil && cs.Audit.State == "overloaded" {
		confidence = model.ConfidencePartial
		return finish(model.HealthOverloaded, reasons)
	}
	if len(reasons) > 0 {
		// 事件已发现但未可靠保存（WAL 持久化失败/损坏隔离/高危 spool 失败）优先标记为 persist_failed；
		// 预算截断/深检跳过标记为 budget_skipped；其余局部降级为 partial。
		if integrityFailed || (perf != nil && (perf.WALPersistFailed > 0 || perf.HighEventLost > 0 || perf.WALCorrupted > 0 || perf.WALIndexFailed > 0 || perf.WALQuarantineFailed > 0 || perf.SpoolHighDropped > 0 || perf.SpoolQuarantined > 0 || perf.SpoolQuarantineFailed > 0)) {
			confidence = model.ConfidencePersistFailed
		} else if scanTruncated || deepSkippedThisRound {
			confidence = model.ConfidenceBudgetSkipped
		} else {
			confidence = model.ConfidencePartial
		}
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

type hostCPUSample struct {
	total  uint64
	idle   uint64
	iowait uint64
	ok     bool
}

type cgroupThrottle struct {
	periods       uint64
	throttled     uint64
	throttledUsec uint64
	ok            bool
}

type hostSample struct {
	CPUPercent             float64
	IOWaitPercent          float64
	PSICPU                 float64
	PSIIO                  float64
	MemAvailPercent        float64
	HasMem                 bool
	CgroupThrottledPercent float64
	DiskWriteBytes         int64
}

func hostExceeded(h hostSample, cpuThr, ioWaitThr, psiThr float64) bool {
	ge := func(v, thr float64) bool { return thr > 0 && v >= thr }
	return ge(h.CPUPercent, cpuThr) || ge(h.IOWaitPercent, ioWaitThr) || ge(h.PSICPU, psiThr) || ge(h.PSIIO, psiThr)
}

// hostMemLow 宿主机可用内存占比低于阈值时返回 true；未读取到 meminfo 时不误判。
func hostMemLow(h hostSample, availPercentThr float64) bool {
	return h.HasMem && availPercentThr > 0 && h.MemAvailPercent <= availPercentThr
}

// sampleHostLocked 采样宿主机 CPU/IO 压力与 Agent 磁盘写入增量。调用方需持有 rm.mu。
func (rm *ResourceManager) sampleHostLocked(now time.Time) hostSample {
	var h hostSample
	if rm.root != nil {
		prevAt := rm.prevHostAt
		cur, ok := readHostCPUStat(rm.root)
		if ok && rm.prevHost.ok && cur.total > rm.prevHost.total {
			dTotal := cur.total - rm.prevHost.total
			dIdle := cur.idle - rm.prevHost.idle
			dIOWait := cur.iowait - rm.prevHost.iowait
			if dTotal > 0 {
				busy := int64(dTotal) - int64(dIdle) - int64(dIOWait)
				if busy < 0 {
					busy = 0
				}
				h.CPUPercent = float64(busy) * 100 / float64(dTotal)
				h.IOWaitPercent = float64(dIOWait) * 100 / float64(dTotal)
			}
		}
		if ok {
			rm.prevHost = cur
		}
		if v, ok := readPSI(rm.root, "/proc/pressure/cpu"); ok {
			h.PSICPU = v
		}
		if v, ok := readPSI(rm.root, "/proc/pressure/io"); ok {
			h.PSIIO = v
		}
		if total, avail := readHostMemory(rm.root); total > 0 {
			pct := float64(avail) * 100 / float64(total)
			if pct < 0 {
				pct = 0
			}
			if pct > 100 {
				pct = 100
			}
			h.MemAvailPercent = pct
			h.HasMem = true
		}
		if cur, ok := readCgroupThrottle(rm.root); ok {
			if rm.prevCG.ok && cur.throttledUsec >= rm.prevCG.throttledUsec && !prevAt.IsZero() {
				dUsec := cur.throttledUsec - rm.prevCG.throttledUsec
				elapsedUsec := float64(now.Sub(prevAt).Microseconds())
				if elapsedUsec > 0 {
					pct := float64(dUsec) * 100 / elapsedUsec
					if pct > 100 {
						pct = 100
					}
					h.CgroupThrottledPercent = pct
				}
			}
			rm.prevCG = cur
		}
		if cur := readSelfWriteBytes(rm.root); cur >= rm.prevDiskW {
			h.DiskWriteBytes = int64(cur - rm.prevDiskW)
			rm.prevDiskW = cur
		}
		rm.prevHostAt = now
	}
	return h
}

// readHostCPUStat 读取 /proc/stat 第一行 cpu 汇总（jiffies）。
func readHostCPUStat(root *fsutil.Root) (hostCPUSample, bool) {
	if root == nil {
		return hostCPUSample{}, false
	}
	data, err := root.ReadString("/proc/stat")
	if err != nil {
		return hostCPUSample{}, false
	}
	for _, line := range strings.Split(data, "\n") {
		fs := strings.Fields(line)
		if len(fs) < 6 || fs[0] != "cpu" {
			continue
		}
		vals := make([]uint64, 0, len(fs)-1)
		for _, f := range fs[1:] {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				v = 0
			}
			vals = append(vals, v)
		}
		if len(vals) < 4 {
			return hostCPUSample{}, false
		}
		var total uint64
		limit := len(vals)
		if limit > 8 { // user..steal
			limit = 8
		}
		for i := 0; i < limit; i++ {
			total += vals[i]
		}
		s := hostCPUSample{total: total, idle: vals[3], ok: true}
		if len(vals) > 4 {
			s.iowait = vals[4]
		}
		return s, true
	}
	return hostCPUSample{}, false
}

// readPSI 读取 /proc/pressure/* 的 some avg10（0~100）。
func readPSI(root *fsutil.Root, p string) (float64, bool) {
	if root == nil {
		return 0, false
	}
	data, err := root.ReadString(p)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(data, "\n") {
		if !strings.HasPrefix(line, "some ") {
			continue
		}
		for _, f := range strings.Fields(line) {
			if strings.HasPrefix(f, "avg10=") {
				v, err := strconv.ParseFloat(strings.TrimPrefix(f, "avg10="), 64)
				if err == nil {
					return v, true
				}
			}
		}
	}
	return 0, false
}

// readCgroupThrottle 读取 cgroup v2/v1 的 CPU 限流统计。
func readCgroupThrottle(root *fsutil.Root) (cgroupThrottle, bool) {
	if root == nil {
		return cgroupThrottle{}, false
	}
	for _, p := range []string{"/sys/fs/cgroup/cpu.stat", "/sys/fs/cgroup/cpu/cpu.stat"} {
		data, err := root.ReadString(p)
		if err != nil {
			continue
		}
		c := cgroupThrottle{ok: true}
		for _, line := range strings.Split(data, "\n") {
			fs := strings.Fields(line)
			if len(fs) != 2 {
				continue
			}
			v, err := strconv.ParseUint(fs[1], 10, 64)
			if err != nil {
				continue
			}
			switch fs[0] {
			case "nr_periods":
				c.periods = v
			case "nr_throttled":
				c.throttled = v
			case "throttled_usec":
				c.throttledUsec = v
			}
		}
		return c, true
	}
	return cgroupThrottle{}, false
}

// readSelfWriteBytes 读取 /proc/self/io 的 write_bytes（磁盘写入累计字节）。
func readSelfWriteBytes(root *fsutil.Root) uint64 {
	if root == nil {
		return 0
	}
	data, err := root.ReadString("/proc/self/io")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(data, "\n") {
		if !strings.HasPrefix(line, "write_bytes:") {
			continue
		}
		fs := strings.Fields(line)
		if len(fs) >= 2 {
			if v, err := strconv.ParseUint(fs[1], 10, 64); err == nil {
				return v
			}
		}
	}
	return 0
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

// readAuditKernelStatsFn 供测试注入内核审计统计，生产默认读取 /proc/sys/kernel/audit_*。
var readAuditKernelStatsFn = readAuditKernelStats

// readAuditKernelStatsValidFn 供 Audit 健康核验逐字段有效性测试注入。
var readAuditKernelStatsValidFn = readAuditKernelStatsValid

// readAuditKernelStats 读取内核 audit backlog / backlog_limit / audit_lost
// （区分 Linux 内核事件丢失与 Agent 自身队列丢弃）。
func readAuditKernelStats(root *fsutil.Root) (backlog, limit, lost int64) {
	backlog, limit, lost, _, _, _ = readAuditKernelStatsValid(root)
	return backlog, limit, lost
}

// readAuditKernelStatsValid 逐字段读取并返回有效性，避免把读取失败/缺失当作 0（正常）。
func readAuditKernelStatsValid(root *fsutil.Root) (backlog, limit, lost int64, backlogOK, limitOK, lostOK bool) {
	if root == nil || !root.IsLive() {
		return 0, 0, 0, false, false, false
	}
	if b, err := root.ReadString("/proc/sys/kernel/audit_backlog"); err == nil {
		if v, perr := strconv.ParseInt(strings.TrimSpace(b), 10, 64); perr == nil && v >= 0 {
			backlog, backlogOK = v, true
		}
	}
	if l, err := root.ReadString("/proc/sys/kernel/audit_backlog_limit"); err == nil {
		if v, perr := strconv.ParseInt(strings.TrimSpace(l), 10, 64); perr == nil && v >= 0 {
			limit, limitOK = v, true
		}
	}
	if v, err := root.ReadString("/proc/sys/kernel/audit_lost"); err == nil {
		if n, perr := strconv.ParseInt(strings.TrimSpace(v), 10, 64); perr == nil && n >= 0 {
			lost, lostOK = n, true
		}
	}
	return
}
