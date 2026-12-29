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
)

// ReliabilityStats 高危/普通事件的可靠性统计。
type ReliabilityStats struct {
	HighEnqueued      int64 `json:"high_event_enqueued_total"`
	HighPersisted     int64 `json:"high_event_persisted_total"`
	HighReported      int64 `json:"high_event_reported_total"`
	HighAcked         int64 `json:"high_event_acked_total"`
	HighPersistFailed int64 `json:"high_event_persist_failed_total"`
	HighLost          int64 `json:"high_event_lost_total"`
	LowLost           int64 `json:"low_event_lost_total"`
	QueueBacklog      int   `json:"event_queue_backlog"`
	WALPending        int   `json:"wal_pending"`
	CursorSaveFailed  int64 `json:"audit_cursor_save_failed_total"`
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
	maxHigh     int
	maxLow      int
	droppedHigh int64
	droppedLow  int64
	eventsTotal int64
	lastErr     string
	unsupported int64
	lostBytes   int64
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

// Replay 启动恢复：将 WAL 中未 ACK 的高危事件重新入队，避免 Agent 重启丢失。
func (p *auditPump) Replay() int {
	if p == nil {
		return 0
	}
	evs := p.wal.Replay()
	if len(evs) == 0 {
		return 0
	}
	p.mu.Lock()
	p.enqueueLocked(evs)
	p.mu.Unlock()
	return len(evs)
}

// nearFull 判断普通事件队列是否接近容量上限（90%）。
// 高危队列满不再阻塞消费：高危事件通过 WAL 可靠落盘，不因消费暂停而遗漏。
func (p *auditPump) nearFull() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.lowQueue)*10 >= p.maxLow*9
}

// pollOnce 执行一轮增量读取、规则评估与高危可靠持久化，随后按事件提交游标。
func (p *auditPump) pollOnce() {
	if p == nil || p.tailer == nil {
		return
	}
	if p.nearFull() {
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
	deep := p.rm == nil || p.rm.AllowDeepScan()
	events := p.evaluate(execs, files, nets, deep)
	offsets := p.tailer.EventOffsets()

	p.mu.Lock()
	safe := p.processEventsLocked(events, offsets)
	p.eventsTotal += int64(len(events))
	p.lastErr = ""
	p.unsupported = p.tailer.Unsupported()
	p.lostBytes = p.tailer.LostBytes()
	p.reliability.QueueBacklog = len(p.highQueue) + len(p.lowQueue)
	p.reliability.WALPending, _, _, _, _ = p.wal.Stats()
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

// processEventsLocked 高危事件先写 WAL；任何持久化失败都限制游标只提交到安全前缀。
func (p *auditPump) processEventsLocked(events []model.BehaviorEvent, offsets map[string]int64) int64 {
	safe := p.tailer.ReadOffset()
	for _, ev := range events {
		off, hasOffset := offsets[ev.EventID]
		if !hasOffset {
			off = p.tailer.CommittedOffset()
		}
		if isHighPriority(ev) {
			p.reliability.HighEnqueued++
			if err := p.wal.Write(ev); err != nil {
				p.reliability.HighPersistFailed++
				p.reliability.HighLost++
				p.droppedHigh++
				if off < safe {
					safe = off
				}
				continue // 不得提交游标，也不得静默丢弃：等待下次重读
			}
			p.reliability.HighPersisted++
			// WAL 已可靠落盘；内存队列满时仅溢出内存副本，不丢失事件。
			if len(p.highQueue) < p.maxHigh {
				p.highQueue = append(p.highQueue, ev)
			}
			continue
		}
		if len(p.lowQueue) >= p.maxLow {
			p.lowQueue = p.lowQueue[1:]
			p.droppedLow++
			p.reliability.LowLost++
		}
		p.lowQueue = append(p.lowQueue, ev)
	}
	return safe
}

func isHighPriority(ev model.BehaviorEvent) bool {
	return ev.Severity == model.Critical || ev.Severity == model.High
}

// enqueueLocked 按优先级入队（用于 WAL 恢复事件）：高危不淘汰，普通满时淘汰最旧并计数。
func (p *auditPump) enqueueLocked(events []model.BehaviorEvent) {
	for _, ev := range events {
		if isHighPriority(ev) {
			if len(p.highQueue) < p.maxHigh {
				p.highQueue = append(p.highQueue, ev)
			}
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
	for _, id := range eventIDs {
		if id == "" {
			continue
		}
		p.reliability.HighReported++
		if p.wal.Has(id) {
			p.wal.Ack(id)
			p.reliability.HighAcked++
		}
	}
	p.reliability.WALPending, _, _, _, _ = p.wal.Stats()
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
	st := p.reliability
	st.QueueBacklog = len(p.highQueue) + len(p.lowQueue)
	st.WALPending, _, _, _, _ = p.wal.Stats()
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
