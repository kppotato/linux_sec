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
	bgTaskCriticalPersist  backgroundTask = "critical_persist"   // 高危事件 WAL 落盘、必要网络补发（任何模式保留，不受非关键预算约束）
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
//   - 通过 backgroundLease 在单锁内完成目录条目、读取字节与任务耗时的检查与预留，
//     任务完成后按真实读取量/耗时结算，失败或取消时释放未用额度；
//   - 核心高危事件 WAL 持久化不占用非关键任务预算；
//   - 记录后台任务耗时、读取字节数、延迟次数与超时次数，供健康面板与性能统计使用。
type backgroundScheduler struct {
	mu              sync.Mutex
	mode            MonitorMode
	generation      uint64 // 预算轮次代号；每次重置轮次递增，防止旧租约污染新轮次计数
	roundAt         time.Time
	roundEntries    int
	roundReadBytes  int64
	roundDurationMS int64
	maxRoundEntries int
	maxRoundRead    int64
	maxRoundMS      int64
	roundWindow     time.Duration

	// 全局在途后台 I/O 并发控制（跨轮次有效）：即使新轮次已获得预算，
	// 旧轮次慢磁盘操作未结束时仍受在途并发上限约束，避免叠加冲击业务磁盘。
	maxInFlight          int
	inFlight             int
	maxTaskDurationMS    int64
	crossGenerationTasks int64

	deferredTasks   int64
	timeoutTasks    int64
	totalReadBytes  int64
	totalDurationMS int64
}

// backgroundLease 单个后台任务的预算租约：
// 检查与预留在同一把锁内完成，防止并发任务同时通过检查导致超预算；
// Settle 按实际读取量/耗时结算并释放未用额度；Release 在任务取消/失败时释放全部预留。
type backgroundLease struct {
	s            *backgroundScheduler
	generation   uint64
	task         backgroundTask
	entries      int
	reservedRead int64
	reservedMS   int64
	released     bool
}

const (
	defaultBackgroundMaxEntries  = 4096
	defaultBackgroundMaxRead     = 16 << 20
	defaultBackgroundMaxMS       = 500
	defaultBackgroundRoundWin    = time.Second
	defaultBackgroundMaxInFlight = 4 // 全局在途后台 I/O 并发上限（PRESSURE 减半）
	// estimateQuarantineMS 单个隔离操作的预估耗时（用于任务开始前的时间预算检查；
	// 完成后按实际耗时结算，未用额度自动释放）。
	estimateQuarantineMS = 25
)

func newBackgroundScheduler() *backgroundScheduler {
	return &backgroundScheduler{
		mode:            ModeNormal,
		roundAt:         time.Now(),
		maxRoundEntries: defaultBackgroundMaxEntries,
		maxRoundRead:    defaultBackgroundMaxRead,
		maxRoundMS:      defaultBackgroundMaxMS,
		roundWindow:     defaultBackgroundRoundWin,
		maxInFlight:     defaultBackgroundMaxInFlight,
	}
}

// newProductionBackgroundScheduler 返回使用生产默认预算的调度器（供集成测试隔离使用）。
func newProductionBackgroundScheduler() *backgroundScheduler {
	return newBackgroundScheduler()
}

// resetRoundLocked 重置单轮 I/O 预算；超过 roundWindow 时自动开启新一轮，
// 避免主循环间隔较长时后台配额长期耗尽。调用方需持有 s.mu。
func (s *backgroundScheduler) resetRoundLocked(now time.Time) {
	if s.roundWindow > 0 && now.Sub(s.roundAt) >= s.roundWindow {
		s.beginRoundLocked(now)
	}
}

// beginRoundLocked 递增轮次代号并重置本轮预算。调用方需持有 s.mu。
func (s *backgroundScheduler) beginRoundLocked(now time.Time) {
	s.generation++
	s.roundAt = now
	s.roundEntries = 0
	s.roundReadBytes = 0
	s.roundDurationMS = 0
}

// limitsLocked 返回当前模式下的单轮条目/读取字节/耗时上限。调用方需持有 s.mu。
func (s *backgroundScheduler) limitsLocked() (entries int, readBytes, ms int64) {
	entries = s.maxRoundEntries
	readBytes = s.maxRoundRead
	ms = s.maxRoundMS
	if s.mode == ModePressure {
		entries /= 4
		readBytes /= 4
		ms /= 4
	}
	if entries <= 0 {
		entries = 1
	}
	if readBytes <= 0 {
		readBytes = 1 << 20
	}
	if ms <= 0 {
		ms = 1
	}
	return entries, readBytes, ms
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
	s.beginRoundLocked(time.Now())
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
	s.beginRoundLocked(time.Now())
	s.mu.Unlock()
}

// Reserve 在单锁内完成模式判定与目录条目/读取字节/耗时预算的检查与预留。
// 核心高危持久化任务返回 nil 租约且始终允许，不受非关键任务预算约束。
// 任一预算不足时拒绝任务、计入延迟/超时次数，调用方应延后执行而非丢弃证据。
func (s *backgroundScheduler) Reserve(task backgroundTask, entries int, maxRead int64, estimateMS int64) (*backgroundLease, bool) {
	if s == nil {
		return nil, backgroundTaskAllowed(ModeNormal, task)
	}
	if task == bgTaskCriticalPersist {
		return nil, true
	}
	if entries < 0 {
		entries = 0
	}
	if maxRead < 0 {
		maxRead = 0
	}
	if estimateMS < 0 {
		estimateMS = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetRoundLocked(time.Now())
	capEntries, capRead, capMS := s.limitsLocked()
	if !backgroundTaskAllowed(s.mode, task) {
		atomic.AddInt64(&s.deferredTasks, 1)
		return nil, false
	}
	capInFlight := s.maxInFlight
	if capInFlight <= 0 {
		capInFlight = defaultBackgroundMaxInFlight
	}
	if s.mode == ModePressure {
		capInFlight /= 2
		if capInFlight <= 0 {
			capInFlight = 1
		}
	}
	timeExceeded := s.roundDurationMS+estimateMS > capMS
	if s.roundEntries+entries > capEntries || s.roundReadBytes+maxRead > capRead ||
		timeExceeded || s.inFlight >= capInFlight {
		atomic.AddInt64(&s.deferredTasks, 1)
		if timeExceeded {
			atomic.AddInt64(&s.timeoutTasks, 1)
		}
		return nil, false
	}
	s.roundEntries += entries
	s.roundReadBytes += maxRead
	s.roundDurationMS += estimateMS
	s.inFlight++
	return &backgroundLease{
		s:            s,
		generation:   s.generation,
		task:         task,
		entries:      entries,
		reservedRead: maxRead,
		reservedMS:   estimateMS,
	}, true
}

// Allow 判断当前模式与剩余时间预算是否允许执行该后台任务（零消耗检查）。
func (s *backgroundScheduler) Allow(task backgroundTask) bool {
	lease, ok := s.Reserve(task, 0, 0, 0)
	if ok {
		lease.Release()
	}
	return ok
}

// AllowMore 判断当前是否还剩时间预算继续执行非关键后台任务（长任务分批停止条件）。
// 核心高危持久化任务不受此限制。
func (s *backgroundScheduler) AllowMore() bool {
	if s == nil {
		return true
	}
	return s.RemainingMS() > 0
}

// RemainingMS 返回本轮剩余时间预算（毫秒），供长任务分批执行决策。
func (s *backgroundScheduler) RemainingMS() int64 {
	if s == nil {
		return defaultBackgroundMaxMS
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetRoundLocked(time.Now())
	_, _, capMS := s.limitsLocked()
	rem := capMS - s.roundDurationMS
	if rem < 0 {
		rem = 0
	}
	return rem
}

// ReserveRead 在单锁内为任务追加预留读取字节，返回实际允许读取的最大字节数（0 表示预算耗尽）。
// 供隔离后取证哈希按需申请：文件隔离已优先完成，哈希预算不足只跳过/截断哈希，不影响隔离本身。
func (l *backgroundLease) ReserveRead(maxBytes int64) int64 {
	if l == nil || l.s == nil || l.task == bgTaskCriticalPersist {
		if maxBytes < 0 {
			return 0
		}
		return maxBytes
	}
	if maxBytes <= 0 {
		return 0
	}
	s := l.s
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetRoundLocked(time.Now())
	// 租约属于旧轮次时不再向新轮次申请哈希读取预算（隔离仍已完成，仅跳过哈希）。
	if l.generation != s.generation {
		return 0
	}
	_, capRead, _ := s.limitsLocked()
	rem := capRead - s.roundReadBytes
	if rem < 0 {
		rem = 0
	}
	if maxBytes > rem {
		maxBytes = rem
	}
	s.roundReadBytes += maxBytes
	l.reservedRead += maxBytes
	return maxBytes
}

// Settle 按真实读取字节与耗时结算任务预算，释放未使用的预留额度；
// 条目配额在任务成功执行后保留消耗。实际耗时超过预估时计入超时次数。
// 仅当租约 generation 与当前预算轮次一致时才修改本轮计数，避免跨轮次污染；
// 累计统计始终更新，跨轮次执行的真实 I/O 仍如实上报。
func (l *backgroundLease) Settle(readBytes int64, dur time.Duration) {
	if l == nil || l.s == nil {
		return
	}
	ms := dur.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	if readBytes < 0 {
		readBytes = 0
	}
	s := l.s
	s.mu.Lock()
	if !l.released {
		l.released = true
		// 在途并发计数跨轮次全局有效：旧轮次慢操作结束才释放槽位。
		if s.inFlight > 0 {
			s.inFlight--
		}
		if l.generation != s.generation {
			atomic.AddInt64(&s.crossGenerationTasks, 1)
		} else {
			s.roundReadBytes -= l.reservedRead
			s.roundDurationMS -= l.reservedMS
			if s.roundReadBytes < 0 {
				s.roundReadBytes = 0
			}
			if s.roundDurationMS < 0 {
				s.roundDurationMS = 0
			}
			s.roundReadBytes += readBytes
			s.roundDurationMS += ms
		}
	}
	s.mu.Unlock()
	// 累计超时统计与本轮预算结算分离：跨轮次完成的任务实际超时也必须计入。
	if ms > l.reservedMS {
		atomic.AddInt64(&s.timeoutTasks, 1)
	}
	for {
		old := atomic.LoadInt64(&s.maxTaskDurationMS)
		if ms <= old || atomic.CompareAndSwapInt64(&s.maxTaskDurationMS, old, ms) {
			break
		}
	}
	if readBytes > 0 {
		atomic.AddInt64(&s.totalReadBytes, readBytes)
	}
	if ms > 0 {
		atomic.AddInt64(&s.totalDurationMS, ms)
	}
}

// Release 在任务失败/取消时释放全部未结算的预留额度（含条目）；
// 仅当 generation 与当前轮次一致时才修改本轮计数。
func (l *backgroundLease) Release() {
	if l == nil || l.s == nil {
		return
	}
	s := l.s
	s.mu.Lock()
	if !l.released {
		l.released = true
		if s.inFlight > 0 {
			s.inFlight--
		}
		if l.generation != s.generation {
			atomic.AddInt64(&s.crossGenerationTasks, 1)
		} else {
			s.roundEntries -= l.entries
			s.roundReadBytes -= l.reservedRead
			s.roundDurationMS -= l.reservedMS
			if s.roundEntries < 0 {
				s.roundEntries = 0
			}
			if s.roundReadBytes < 0 {
				s.roundReadBytes = 0
			}
			if s.roundDurationMS < 0 {
				s.roundDurationMS = 0
			}
		}
	}
	s.mu.Unlock()
}

// IOStats 返回当前在途后台 I/O 任务数、最长单任务执行耗时与跨轮次完成任务数。
func (s *backgroundScheduler) IOStats() (inFlight int, maxTaskDurationMS, crossGenerationTasks int64) {
	if s == nil {
		return 0, 0, 0
	}
	s.mu.Lock()
	inFlight = s.inFlight
	s.mu.Unlock()
	return inFlight,
		atomic.LoadInt64(&s.maxTaskDurationMS),
		atomic.LoadInt64(&s.crossGenerationTasks)
}

// Stats 返回累计延迟任务数、超时任务数、后台读取字节与耗时（毫秒）。
func (s *backgroundScheduler) Stats() (deferred, timeouts, readBytes, durationMS int64) {
	if s == nil {
		return 0, 0, 0, 0
	}
	return atomic.LoadInt64(&s.deferredTasks),
		atomic.LoadInt64(&s.timeoutTasks),
		atomic.LoadInt64(&s.totalReadBytes),
		atomic.LoadInt64(&s.totalDurationMS)
}

// modeScale 按统一后台调度器的资源模式缩放隔离预算：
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
