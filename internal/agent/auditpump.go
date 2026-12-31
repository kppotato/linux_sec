package agent

import (
	"context"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/containers"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 有界优先级队列容量：高危事件优先保留（并可靠落盘 WAL），普通事件队列独立有界。
const (
	defaultAuditHighQueue = 4096
	defaultAuditLowQueue  = 2048
	// defaultAuditRetryCap 高危事件 WAL 持久化失败后的内存重试队列上限。
	// 达到上限后暂停读取 audit 日志（背压），不推进游标，避免丢失或内存无界增长。
	defaultAuditRetryCap = 1024
	// auditRefillBatch 单次从 WAL 分页补充到内存队列的最大条数，避免积压恢复时一次读入过多文件造成 I/O 尖峰。
	auditRefillBatch = 256
)

// retryHighEvent 等待重试 WAL 持久化的高危事件。
type retryHighEvent struct {
	ev model.BehaviorEvent
}

// ReliabilityStats 高危/普通事件的可靠性统计。
type ReliabilityStats struct {
	HighEnqueued        int64     `json:"high_event_enqueued_total"`
	HighPersisted       int64     `json:"high_event_persisted_total"`
	HighReported        int64     `json:"high_event_reported_total"`
	HighAcked           int64     `json:"high_event_acked_total"`
	HighPersistFailed   int64     `json:"high_event_persist_failed_total"`
	HighLost            int64     `json:"high_event_lost_total"`
	LowLost             int64     `json:"low_event_lost_total"`
	QueueBacklog        int       `json:"event_queue_backlog"`
	WALPending          int       `json:"wal_pending"`
	WALMaxPending       int       `json:"wal_pending_max"`
	WALBytes            int64     `json:"wal_bytes"`
	WALOldestWaitSec    int64     `json:"wal_oldest_wait_sec"`
	WALWriteFailed      int64     `json:"wal_write_failed_total"`
	WALReadFailed       int64     `json:"wal_read_failed_total"`
	WALCorrupted        int64     `json:"wal_corrupted_total"`
	WALQuarantined      int64     `json:"wal_quarantined_total"`
	WALQuarantineFailed int64     `json:"wal_quarantine_failed_total"`
	WALIndexFailed      int64     `json:"wal_index_failed_total"`
	WALSyncFailed       int64     `json:"wal_sync_failed_total"` // 写入阶段目录 fsync 失败
	WALAckSyncFailed    int64     `json:"wal_ack_sync_failed_total"`
	WALMissing          int64     `json:"wal_missing_total"`
	WALOversized        int64     `json:"wal_oversized_total"`
	WALCleanupUncertain bool      `json:"wal_cleanup_uncertain"`
	WALCleanupFailedAt  time.Time `json:"wal_cleanup_failed_at,omitempty"`
	WALCleanupSuccessAt time.Time `json:"wal_cleanup_success_at,omitempty"`
	WALRetry            int64     `json:"wal_retry_total"`
	WALCapacityPercent  float64   `json:"wal_capacity_percent"`
	WALNearFull         bool      `json:"wal_near_full"`
	CursorSaveFailed    int64     `json:"audit_cursor_save_failed_total"`
}

// auditPump 后台增量消费 auditd 日志：
// 读取 audit.log → 跨批组装解析 → 规则评估 → 高危事件先写入 WAL 并同步落盘 →
// 按事件成功持久化情况提交 audit 游标（部分失败只提交安全前缀）→ 异步处理上报 → 服务端 ACK 后清理 WAL。
// 普通事件队列独立有界，拥堵只影响普通事件，绝不阻塞高危事件读取与持久化。
type auditPump struct {
	mu          sync.Mutex
	tailer      *behavior.AuditTailer
	root        *fsutil.Root
	hostID      string
	rm          *ResourceManager
	wal         *eventWAL
	highQueue   []model.BehaviorEvent
	lowQueue    []model.BehaviorEvent
	retryHigh   []retryHighEvent    // WAL 写入失败的高危事件（有界），游标停在对应事件起始偏移等待重试
	highQueued  map[string]struct{} // 已进入 highQueue 的高危事件 ID，防止重试成功后又从日志重读时重复入队
	maxHigh     int
	maxLow      int
	droppedHigh int64
	droppedLow  int64
	eventsTotal int64
	lastErr     string
	unsupported int64
	lostBytes   int64
	lastReadAt  time.Time
	lastEventAt time.Time
	reliability ReliabilityStats
}

func newAuditPump(root *fsutil.Root, hostID string, tailer *behavior.AuditTailer) *auditPump {
	return &auditPump{
		tailer:  tailer,
		root:    root,
		hostID:  hostID,
		maxHigh: defaultAuditHighQueue,
		maxLow:  defaultAuditLowQueue,
	}
}

func (p *auditPump) run(ctx context.Context) {
	if p == nil || p.tailer == nil {
		return
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.pollOnce()
		}
	}
}

// Replay 启动恢复：从 WAL 分页补充最多一内存队列容量的未 ACK 高危事件，
// 其余事件保留在 WAL，由后续 Drain 按顺序继续补充，避免一次性全部读入内存或永久滞留。
func (p *auditPump) Replay() int {
	if p == nil || p.wal == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refillHighLocked()
}

// refillHighLocked 从 WAL 按写入顺序补充高危事件到内存队列（最多填满到 maxHigh）。
// 已在队列/在途（highQueued）的事件跳过；WAL 是权威待发送队列，内存队列仅作缓存。
func (p *auditPump) refillHighLocked() int {
	if p == nil || p.wal == nil {
		return 0
	}
	room := p.maxHigh - len(p.highQueue)
	if room <= 0 {
		return 0
	}
	if room > auditRefillBatch {
		room = auditRefillBatch
	}
	evs := p.wal.Pending(room, p.highQueued)
	added := 0
	for _, ev := range evs {
		before := len(p.highQueue)
		p.enqueueHighLocked(ev)
		if len(p.highQueue) > before {
			added++
		}
	}
	return added
}

// syncWALStatsLocked 同步 WAL 积压/容量/最老等待指标。
func (p *auditPump) syncWALStatsLocked() {
	if p == nil || p.wal == nil {
		return
	}
	p.reliability.WALPending, _, _, _, _ = p.wal.Stats()
	b := p.wal.Backlog()
	p.reliability.WALMaxPending = b.MaxPending
	p.reliability.WALBytes = b.Bytes
	p.reliability.WALOldestWaitSec = int64(b.Oldest / time.Second)
	p.reliability.WALWriteFailed = b.WriteFailed
	p.reliability.WALReadFailed = b.ReadFailed
	p.reliability.WALCorrupted = b.Corrupted
	p.reliability.WALQuarantined = b.Quarantined
	p.reliability.WALQuarantineFailed = b.QuarantineFailed
	p.reliability.WALIndexFailed = b.IndexFailed
	p.reliability.WALSyncFailed = b.SyncFailed
	p.reliability.WALAckSyncFailed = b.AckSyncFailed
	p.reliability.WALMissing = b.Missing
	p.reliability.WALOversized = b.Oversized
	p.reliability.WALCleanupUncertain = b.CleanupUncertain
	p.reliability.WALCleanupFailedAt = b.LastCleanupFailedAt
	p.reliability.WALCleanupSuccessAt = b.LastCleanupSuccessAt
	p.reliability.WALCapacityPercent = b.CapacityPercent
	p.reliability.WALNearFull = b.NearFull
}

// LastReadAt 返回最近一次成功读取 audit 日志的时间（Agent 自身健康状态上报用）。
func (p *auditPump) LastReadAt() time.Time {
	if p == nil {
		return time.Time{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastReadAt
}

// LastEventAt 返回最近一次实际解析出 Audit 事件的时间（区别于轮询时间）。
func (p *auditPump) LastEventAt() time.Time {
	if p == nil {
		return time.Time{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastEventAt
}

// pollOnce 执行一轮增量读取、规则评估与高危可靠持久化，随后按事件提交游标。
func (p *auditPump) pollOnce() {
	if p == nil || p.tailer == nil {
		return
	}
	// 注意：不再因普通事件队列接近满载而停止读取 audit 日志。
	// 普通事件拥堵只限制普通事件入队（满时淘汰最旧普通事件并计数），
	// 高危事件仍持续解析并写入 WAL；只有高危事件持久化失败时才执行真正的安全背压。
	// 先重试上轮 WAL 写入失败的高危事件；仍失败则暂停本轮读取（背压）且不推进游标，
	// 避免在 WAL 不可写时继续产生无法持久化的高危事件。
	if !p.retryPendingWAL() {
		return
	}
	// 资源压力下缩小单轮读取字节数，避免积压日志一次性涌入造成内存尖峰。
	normalMax := p.tailer.Assembly.MaxBytesPerPoll
	if normalMax <= 0 {
		normalMax = behavior.DefaultAuditAssemblyConfig().MaxBytesPerPoll
	}
	if p.rm != nil && p.rm.Mode() != ModeNormal {
		p.tailer.MaxBytesPerPoll = 512 << 10
	} else {
		p.tailer.MaxBytesPerPoll = normalMax
	}
	execs, files, nets, err := p.tailer.Poll()
	if err != nil {
		p.mu.Lock()
		p.lastErr = err.Error()
		p.mu.Unlock()
		return
	}
	p.mu.Lock()
	p.lastReadAt = time.Now()
	if len(execs)+len(files)+len(nets) > 0 {
		p.lastEventAt = p.lastReadAt
	}
	p.mu.Unlock()
	deep := p.rm == nil || p.rm.AllowDeepScan()
	events := p.evaluate(execs, files, nets, deep)
	starts := p.tailer.EventStartOffsets()

	p.mu.Lock()
	p.lastErr = ""
	// 先把 WAL 中更早积压的事件补充进内存队列，再处理本轮新事件，尽量保持 FIFO 顺序。
	p.refillHighLocked()
	safe := p.processEventsLocked(events, starts)
	p.eventsTotal += int64(len(events))
	p.unsupported = p.tailer.Unsupported()
	p.lostBytes = p.tailer.LostBytes()
	p.reliability.QueueBacklog = len(p.highQueue) + len(p.lowQueue)
	p.syncWALStatsLocked()
	p.mu.Unlock()
	// 游标仅在对应高危事件成功落盘后提交；部分失败时只提交安全前缀。
	// 游标持久化失败时内存偏移不推进（下轮重读并幂等去重），同时计入可靠性统计与健康原因。
	if cerr := p.tailer.CommitUpTo(safe); cerr != nil {
		p.mu.Lock()
		p.reliability.CursorSaveFailed++
		p.lastErr = "audit 游标持久化失败: " + cerr.Error()
		p.mu.Unlock()
	}
}

// processEventsLocked 高危事件先写 WAL（组提交：批量写文件后统一目录 fsync）；
// 任何持久化失败都限制游标只提交到失败事件的起始偏移之前，确保下轮重读该事件而不是越过它；
// 失败事件进入有界内存重试队列。普通事件队列独立有界。
func (p *auditPump) processEventsLocked(events []model.BehaviorEvent, starts map[string]int64) int64 {
	safe := p.tailer.ReadOffset()
	var highs []model.BehaviorEvent
	for _, ev := range events {
		if isHighPriority(ev) {
			highs = append(highs, ev)
			continue
		}
		if len(p.lowQueue) >= p.maxLow {
			p.lowQueue = p.lowQueue[1:]
			p.droppedLow++
			p.reliability.LowLost++
		}
		p.lowQueue = append(p.lowQueue, ev)
	}
	if len(highs) == 0 {
		return safe
	}
	for range highs {
		p.reliability.HighEnqueued++
	}
	persisted, err := p.wal.WriteBatch(highs)
	for i := 0; i < persisted && i < len(highs); i++ {
		p.reliability.HighPersisted++
		// WAL 已可靠落盘；内存队列满时仅溢出内存副本，不丢失事件（WAL 保留，由 Drain 后分页补充）。
		p.enqueueHighLocked(highs[i])
	}
	if err != nil {
		p.lastErr = "高危事件 WAL 持久化失败: " + err.Error()
		for i := persisted; i < len(highs); i++ {
			ev := highs[i]
			p.reliability.HighPersistFailed++
			// 游标最多提交到失败事件的起始偏移（未知时退回当前已提交偏移），
			// 不能提交到事件结束偏移，否则崩溃/重启后会跳过该事件。
			cut := p.tailer.CommittedOffset()
			if st, ok := starts[ev.EventID]; ok && st >= 0 && st <= safe {
				cut = st
			}
			if cut < safe {
				safe = cut
			}
			if len(p.retryHigh) < defaultAuditRetryCap {
				p.retryHigh = append(p.retryHigh, retryHighEvent{ev: ev})
			} else {
				// 重试队列也满：暂停后续读取（由 retryPendingWAL 背压），已读事件保留在游标之前，
				// 进程崩溃后仍可从 audit 日志重读；此处仅记录显式统计，不静默丢弃。
				p.reliability.HighLost++
				p.droppedHigh++
			}
		}
	}
	return safe
}

// retryPendingWAL 重试上轮 WAL 持久化失败的高危事件。
// 全部成功（或没有待重试事件）返回 true；仍有失败返回 false，调用方应暂停本轮读取并保持游标不推进。
func (p *auditPump) retryPendingWAL() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.retryHigh) == 0 {
		return true
	}
	evs := make([]model.BehaviorEvent, len(p.retryHigh))
	for i := range p.retryHigh {
		evs[i] = p.retryHigh[i].ev
	}
	p.reliability.WALRetry += int64(len(evs))
	persisted, err := p.wal.WriteBatch(evs)
	for i := 0; i < persisted && i < len(evs); i++ {
		p.reliability.HighPersisted++
		p.enqueueHighLocked(evs[i])
	}
	if err != nil {
		p.lastErr = "高危事件 WAL 持久化失败: " + err.Error()
		p.retryHigh = append([]retryHighEvent(nil), p.retryHigh[persisted:]...)
	} else {
		p.retryHigh = nil
	}
	p.syncWALStatsLocked()
	return len(p.retryHigh) == 0
}

func isHighPriority(ev model.BehaviorEvent) bool {
	return ev.Severity == model.Critical || ev.Severity == model.High
}

// enqueueHighLocked 将高危事件放入内存上报队列；同一 EventID 只入队一次。
// 事件已通过 WAL 落盘，内存队列满时只溢出内存副本（WAL 保留待重启补发）。
func (p *auditPump) enqueueHighLocked(ev model.BehaviorEvent) {
	id := ev.EventID
	if id == "" {
		id = walEventID(ev)
	}
	if p.highQueued == nil {
		p.highQueued = map[string]struct{}{}
	}
	if _, dup := p.highQueued[id]; dup {
		return
	}
	if len(p.highQueue) >= p.maxHigh {
		return
	}
	p.highQueue = append(p.highQueue, ev)
	p.highQueued[id] = struct{}{}
}

// enqueueLocked 按优先级入队（用于 WAL 恢复事件）：高危不淘汰，普通满时淘汰最旧并计数。
func (p *auditPump) enqueueLocked(events []model.BehaviorEvent) {
	for _, ev := range events {
		if isHighPriority(ev) {
			p.enqueueHighLocked(ev)
			continue
		}
		if len(p.lowQueue) >= p.maxLow {
			p.lowQueue = p.lowQueue[1:]
			p.droppedLow++
			p.reliability.LowLost++
		}
		p.lowQueue = append(p.lowQueue, ev)
	}
}

// AckReported 在服务端确认上报后清理 WAL 中已确认的事件。
func (p *auditPump) AckReported(eventIDs []string) {
	if p == nil || len(eventIDs) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var ackIDs []string
	for _, id := range eventIDs {
		if id == "" {
			continue
		}
		p.reliability.HighReported++
		if p.wal.Has(id) {
			ackIDs = append(ackIDs, id)
		}
		delete(p.highQueued, id)
	}
	if n := p.wal.AckMany(ackIDs); n > 0 {
		p.reliability.HighAcked += int64(n)
	}
	p.syncWALStatsLocked()
}

// ReleaseHigh 上报与本地暂存均失败时释放内存去重记录（WAL 保留），
// 使事件在下一轮 Drain/refill 时仍能从 WAL 重新取出，不丢失发送机会。
func (p *auditPump) ReleaseHigh(eventIDs []string) {
	if p == nil || len(eventIDs) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, id := range eventIDs {
		delete(p.highQueued, id)
	}
	p.refillHighLocked()
}

func (p *auditPump) evaluate(execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent, deep bool) []model.BehaviorEvent {
	behavior.EnrichProcessKeys(p.root, p.hostID, execs, files, nets)
	var out []model.BehaviorEvent
	for i := range execs {
		execs[i].Container = containers.ResolveContainer(p.root, execs[i].Proc.PID)
		out = append(out, behavior.EvaluateExecEvent(execs[i], p.root, p.hostID)...)
	}
	for i := range files {
		files[i].Container = containers.ResolveContainer(p.root, files[i].Proc.PID)
	}
	out = append(out, behavior.EvaluateFileEvents(files, p.hostID)...)
	for i := range nets {
		nets[i].Container = containers.ResolveContainer(p.root, nets[i].Proc.PID)
		if deep {
			behavior.ResolveNetProto(p.root, &nets[i])
		}
	}
	out = append(out, behavior.EvaluateNetEvents(nets, p.hostID)...)
	return out
}

// Drain 取走队列中的全部事件（高优先级在前）。
func (p *auditPump) Drain() []model.BehaviorEvent {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.highQueue) == 0 && len(p.lowQueue) == 0 {
		return nil
	}
	out := make([]model.BehaviorEvent, 0, len(p.highQueue)+len(p.lowQueue))
	out = append(out, p.highQueue...)
	out = append(out, p.lowQueue...)
	p.highQueue = nil
	p.lowQueue = nil
	// 不清 highQueued：已交给调用方但尚未 ACK 的事件仍在途，refill 需跳过它们避免重复上报；
	// 服务端 ACK 或上报彻底失败调用 ReleaseHigh 后才释放。随后立即从 WAL 补充下一批。
	p.refillHighLocked()
	return out
}

// QueueStats 返回队列长度、总容量与累计丢弃数。
func (p *auditPump) QueueStats() (length, capacity int, dropped int64, maxWait time.Duration) {
	if p == nil {
		return 0, 0, 0, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	length = len(p.highQueue) + len(p.lowQueue)
	capacity = p.maxHigh + p.maxLow
	dropped = p.droppedHigh + p.droppedLow
	var oldest time.Time
	if len(p.highQueue) > 0 {
		oldest = p.highQueue[0].Time
	}
	if len(p.lowQueue) > 0 && (oldest.IsZero() || p.lowQueue[0].Time.Before(oldest)) {
		oldest = p.lowQueue[0].Time
	}
	if !oldest.IsZero() {
		maxWait = time.Since(oldest)
		if maxWait < 0 {
			maxWait = 0
		}
	}
	return
}

// ReliabilityStats 返回高危/普通事件可靠性统计快照。
func (p *auditPump) ReliabilityStats() ReliabilityStats {
	if p == nil {
		return ReliabilityStats{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.syncWALStatsLocked()
	st := p.reliability
	st.QueueBacklog = len(p.highQueue) + len(p.lowQueue)
	return st
}

// Status 返回 audit 采集状态：是否正常、原因（未知架构/日志缺口/队列丢弃/错误）与累计事件数。
func (p *auditPump) Status() (events int64, ok bool, reason string) {
	if p == nil {
		return 0, false, "audit 采集未启动"
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lastErr != "" {
		return p.eventsTotal, false, p.lastErr
	}
	var parts []string
	if p.unsupported > 0 {
		parts = append(parts, "存在 "+itoa64(p.unsupported)+" 条未知架构/未知 syscall 的 audit 记录未解析")
	}
	if p.lostBytes > 0 {
		parts = append(parts, "日志轮转存在缺口约 "+itoa64(p.lostBytes)+" 字节")
	}
	if p.droppedLow > 0 || p.droppedHigh > 0 {
		parts = append(parts, "队列丢弃普通事件 "+itoa64(p.droppedLow)+" 条、高危事件持久化失败 "+itoa64(p.droppedHigh)+" 条")
	}
	return p.eventsTotal, true, joinReasons(parts)
}

// LostBytes 返回轮转缺口字节数。
func (p *auditPump) LostBytes() int64 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lostBytes
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func joinReasons(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += "；"
		}
		out += p
	}
	return out
}
