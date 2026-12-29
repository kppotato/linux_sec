package agent

import (
	"sync"
	"sync/atomic"
	"time"
)

// backgroundTask 后台任务类别。统一资源调度区分"核心采集/高危持久化"与"非关键后台任务"：
// 资源降级时只允许缩减或延迟非关键任务，绝不静默丢弃高危事件。
type backgroundTask string

const (
	bgTaskCriticalPersist  backgroundTask = "critical_persist"   // 高危事件 WAL 落盘、必要网络补发（任何模式保留）
	bgTaskAuditPoll        backgroundTask = "audit_poll"         // 核心 auditd 增量采集（任何模式保留）
	bgTaskDeepScan         backgroundTask = "deep_scan"          // 正常 /proc 与服务进程深度扫描
	bgTaskSpoolCalibration backgroundTask = "spool_calibration"  // 正常 spool 容量校准
	bgTaskQuarantine       backgroundTask = "quarantine"         // 损坏文件隔离与取证哈希
	bgTaskNonUrgentCleanup backgroundTask = "non_urgent_cleanup" // 非紧急过期清理
)

// backgroundTaskAllowed 返回在指定资源模式下是否允许执行该类任务。
func backgroundTaskAllowed(mode MonitorMode, task backgroundTask) bool {
	switch mode {
	case ModeCritical:
		// 仅保留核心审计采集与高危可靠持久化；非关键深检、校准、隔离与清理全部暂停（文件与索引保留，恢复后继续）。
		return task == bgTaskCriticalPersist || task == bgTaskAuditPoll
	case ModePressure:
		// 压力下允许核心与受预算缩减的深检/隔离；延迟非紧急校准与清理。
		switch task {
		case bgTaskCriticalPersist, bgTaskAuditPoll, bgTaskDeepScan, bgTaskQuarantine:
			return true
		default:
			return false
		}
	default:
		return true
	}
}

// backgroundScheduler 统一后台任务调度与磁盘 I/O 预算：
//   - 按 NORMAL/PRESSURE/CRITICAL 三态决定任务是否允许执行；
//   - 限制每轮后台目录扫描条目数、哈希/读取字节数与执行耗时；
//   - 记录后台任务耗时、读取字节数与延迟执行次数，供健康面板与性能统计使用。
type backgroundScheduler struct {
	mu              sync.Mutex
	mode            MonitorMode
	roundAt         time.Time
	roundEntries    int
	roundReadBytes  int64
	roundDurationMS int64
	maxRoundEntries int
	maxRoundRead    int64
	maxRoundMS      int64
	roundWindow     time.Duration

	deferredTasks   int64
	totalReadBytes  int64
	totalDurationMS int64
}

const (
	defaultBackgroundMaxEntries = 4096
	defaultBackgroundMaxRead    = 16 << 20
	defaultBackgroundMaxMS      = 500
	defaultBackgroundRoundWin   = 10 * time.Second
)

func newBackgroundScheduler() *backgroundScheduler {
	return &backgroundScheduler{
		mode:            ModeNormal,
		roundAt:         time.Now(),
		maxRoundEntries: defaultBackgroundMaxEntries,
		maxRoundRead:    defaultBackgroundMaxRead,
		maxRoundMS:      defaultBackgroundMaxMS,
		roundWindow:     defaultBackgroundRoundWin,
	}
}

// resetRoundLocked 重置单轮 I/O 预算；超过 roundWindow 时自动开启新一轮，
// 避免主循环间隔较长时后台配额长期耗尽。
func (s *backgroundScheduler) resetRoundLocked(now time.Time) {
	if s.roundWindow > 0 && now.Sub(s.roundAt) >= s.roundWindow {
		s.roundAt = now
		s.roundEntries = 0
		s.roundReadBytes = 0
		s.roundDurationMS = 0
	}
}

// defaultBackground 进程级默认后台调度器，由 Agent 启动时同步 ResourceManager 模式。
var defaultBackground = newBackgroundScheduler()

// SetMode 同步资源模式并重置本轮 I/O 预算。
func (s *backgroundScheduler) SetMode(mode MonitorMode) {
	if s == nil {
		return
	}
	if mode != ModeNormal && mode != ModePressure && mode != ModeCritical {
		mode = ModeNormal
	}
	s.mu.Lock()
	s.mode = mode
	s.roundAt = time.Now()
	s.roundEntries = 0
	s.roundReadBytes = 0
	s.roundDurationMS = 0
	s.mu.Unlock()
}

// Mode 返回当前模式。
func (s *backgroundScheduler) Mode() MonitorMode {
	if s == nil {
		return ModeNormal
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mode
}

// BeginRound 开始新一轮后台任务，重置单轮 I/O 预算。
func (s *backgroundScheduler) BeginRound() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.roundAt = time.Now()
	s.roundEntries = 0
	s.roundReadBytes = 0
	s.roundDurationMS = 0
	s.mu.Unlock()
}

// Allow 判断当前模式是否允许执行该后台任务；被延迟时计数上报，不静默丢弃。
func (s *backgroundScheduler) Allow(task backgroundTask) bool {
	if s == nil {
		return backgroundTaskAllowed(ModeNormal, task)
	}
	s.mu.Lock()
	ok := backgroundTaskAllowed(s.mode, task)
	if !ok {
		atomic.AddInt64(&s.deferredTasks, 1)
	}
	s.mu.Unlock()
	return ok
}

// AllowEntry 预留本轮目录条目/文件配额（检查成功后立即扣减，避免调用方绕过预算）。
func (s *backgroundScheduler) AllowEntry(n int) bool {
	if s == nil || n <= 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetRoundLocked(time.Now())
	if s.mode == ModeCritical {
		return false
	}
	cap := s.maxRoundEntries
	if s.mode == ModePressure {
		cap /= 4
	}
	if cap <= 0 {
		cap = 1
	}
	if s.roundEntries+n > cap {
		return false
	}
	s.roundEntries += n
	return true
}

// AllowRead 判断本轮是否还能读取指定字节数（只检查不预扣，避免按最大可能值虚扣预算；
// 实际读取量由 RecordIO 精确扣减；核心高危持久化任务不受此限制）。
func (s *backgroundScheduler) AllowRead(bytes int64, task backgroundTask) bool {
	if s == nil || bytes <= 0 || task == bgTaskCriticalPersist {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetRoundLocked(time.Now())
	if s.mode == ModeCritical {
		return false
	}
	cap := s.maxRoundRead
	if s.mode == ModePressure {
		cap /= 4
	}
	if cap <= 0 {
		cap = 1 << 20
	}
	return s.roundReadBytes+bytes <= cap
}

// RecordIO 记录一次后台任务的实际读取字节与耗时，并精确扣减本轮读取配额
// （条目配额已由 AllowEntry 预留）。
func (s *backgroundScheduler) RecordIO(entries int, readBytes int64, dur time.Duration) {
	if s == nil {
		return
	}
	ms := dur.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	s.mu.Lock()
	s.resetRoundLocked(time.Now())
	if readBytes > 0 {
		s.roundReadBytes += readBytes
	}
	s.roundDurationMS += ms
	s.mu.Unlock()
	if readBytes > 0 {
		atomic.AddInt64(&s.totalReadBytes, readBytes)
	}
	if ms > 0 {
		atomic.AddInt64(&s.totalDurationMS, ms)
	}
}

// Stats 返回累计延迟任务数、后台读取字节与耗时（毫秒）。
func (s *backgroundScheduler) Stats() (deferred int64, readBytes int64, durationMS int64) {
	if s == nil {
		return 0, 0, 0
	}
	return atomic.LoadInt64(&s.deferredTasks),
		atomic.LoadInt64(&s.totalReadBytes),
		atomic.LoadInt64(&s.totalDurationMS)
}

// modeScale 按统一资源模式缩放非关键后台任务预算：
// NORMAL 全量，PRESSURE 减半数量/四分之一哈希，CRITICAL 返回 (0,0) 暂停。
func (s *backgroundScheduler) modeScale(baseFiles int, baseHash int64) (files int, hash int64) {
	switch s.Mode() {
	case ModeCritical:
		return 0, 0
	case ModePressure:
		files = baseFiles / 2
		if files < 1 {
			files = 1
		}
		hash = baseHash / 4
		if hash <= 0 {
			hash = 1 << 20
		}
		return files, hash
	default:
		return baseFiles, baseHash
	}
}
