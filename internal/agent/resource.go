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
	prevAt     time.Time
	last       *model.PerfStatus
	degraded   int64
	recoveries int64
	enabled    bool
}

// NewResourceManager 创建资源管理器。enabled=false 时始终处于 NORMAL 且只做只读指标采集。
func NewResourceManager(root *fsutil.Root, limits ResourceLimits, enabled bool) *ResourceManager {
	if limits.PressureRSSBytes <= 0 {
		limits = DefaultResourceLimits()
	}
	return &ResourceManager{
		root:    root,
		limits:  limits,
		mode:    ModeNormal,
		enabled: enabled,
	}
}

// Sample 采集一次自身指标并更新三态模式（带滞回）。
// queueLen/queueCap 来自事件队列；auditBacklog/auditLost 来自内核 audit（不可用时为 0）。
func (rm *ResourceManager) Sample(now time.Time, queueLen, queueCap int, queueDropped int64, auditBacklog, auditLost int64, scanDur time.Duration, scanCount int, deepSkipped int64) *model.PerfStatus {
	if rm == nil {
		return nil
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	cpu := rm.sampleCPU(now)
	rss := readSelfRSS(rm.root)
	backlog, limit, kernelLost := readAuditKernelStats(rm.root)
	if auditLost > 0 {
		kernelLost += auditLost
	}

	st := &model.PerfStatus{
		Mode:                string(rm.mode),
		AgentCPUPercent:     cpu,
		AgentMemoryRSSBytes: rss,
		AgentGoroutines:     runtime.NumGoroutine(),
		MaxWorkers:          rm.limits.MaxWorkers,
		QueueLength:         queueLen,
		QueueCapacity:       queueCap,
		QueueDropped:        queueDropped,
		AuditBacklog:        backlog,
		AuditBacklogLimit:   limit,
		AuditLost:           kernelLost,
		ProcScanDurationMS:  scanDur.Milliseconds(),
		ProcScanCount:       scanCount,
		DeepScanSkipped:     deepSkipped,
	}

	if !rm.enabled {
		st.Mode = string(ModeNormal)
		rm.last = st
		return st
	}

	// 判定压力等级：CPU / RSS / 队列接近满载 / 扫描耗时超预算。
	queuePressure := queueCap > 0 && queueLen*4 >= queueCap*3
	scanPressure := scanDur > rm.limits.NormalScanBudget*2
	critical := rss >= rm.limits.CriticalRSSBytes || cpu >= rm.limits.CriticalCPUPercent || (queueCap > 0 && queueLen >= queueCap)
	pressure := rss >= rm.limits.PressureRSSBytes || cpu >= rm.limits.PressureCPUPercent || queuePressure || scanPressure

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
	if rss >= rm.limits.PressureRSSBytes {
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

// DegradedTotal / RecoveryTotal 返回累计降级与恢复次数。
func (rm *ResourceManager) DegradedTotal() (degraded, recoveries int64) {
	if rm == nil {
		return 0, 0
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return rm.degraded, rm.recoveries
}

// sampleCPU 通过 /proc/self/stat 计算 Agent 自身单核 CPU 百分比（Linux 下有效）。
func (rm *ResourceManager) sampleCPU(now time.Time) float64 {
	if rm.root == nil || !rm.root.Exists("/proc/self/stat") {
		return 0
	}
	st, err := rm.root.ReadString("/proc/self/stat")
	if err != nil {
		return 0
	}
	rb := strings.LastIndex(st, ")")
	if rb < 0 {
		return 0
	}
	fields := strings.Fields(st[rb+1:])
	if len(fields) < 13 {
		return 0
	}
	utime, e1 := strconv.ParseUint(fields[11], 10, 64)
	stime, e2 := strconv.ParseUint(fields[12], 10, 64)
	if e1 != nil || e2 != nil {
		return 0
	}
	cur := utime + stime
	defer func() { rm.prevCPU, rm.prevAt = cur, now }()
	if rm.prevAt.IsZero() || now.Sub(rm.prevAt) <= 0 {
		return 0
	}
	// Linux USER_HZ 常量为 100 ticks/s。
	elapsed := now.Sub(rm.prevAt).Seconds()
	pct := float64(cur-rm.prevCPU) / 100.0 / elapsed * 100.0
	if pct < 0 {
		return 0
	}
	return pct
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
