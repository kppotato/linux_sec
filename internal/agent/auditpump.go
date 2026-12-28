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

// 有界优先级队列容量：高危事件优先保留，普通事件溢出时聚合丢弃并计数。
const (
	defaultAuditHighQueue = 4096
	defaultAuditLowQueue  = 2048
)

// auditPump 后台增量消费 auditd 日志：每 1s 读取新增日志 → 解析 → 套规则 → 入有界优先级队列，
// 主循环 Drain 后随本轮上报。队列接近满时暂停消费且不提交游标（不丢事件），
// 队列溢出时优先淘汰低优先级事件并记录丢弃数，高危事件不因限流丢失。
type auditPump struct {
	mu          sync.Mutex
	tailer      *behavior.AuditTailer
	root        *fsutil.Root
	hostID      string
	rm          *ResourceManager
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

// nearFull 判断有界队列是否接近容量上限（90%）。
func (p *auditPump) nearFull() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.highQueue)*10 >= p.maxHigh*9 || len(p.lowQueue)*10 >= p.maxLow*9
}

// pollOnce 执行一轮增量读取与规则评估；队列接近满时直接返回（背压，不推进游标）。
func (p *auditPump) pollOnce() {
	if p == nil || p.tailer == nil {
		return
	}
	if p.nearFull() {
		return
	}
	// 资源压力下缩小单轮读取字节数，避免积压日志一次性涌入造成内存尖峰。
	if p.rm != nil && p.rm.Mode() != ModeNormal {
		p.tailer.MaxBytesPerPoll = 512 << 10
	} else {
		p.tailer.MaxBytesPerPoll = 2 << 20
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
	p.mu.Lock()
	p.enqueueLocked(events)
	p.eventsTotal += int64(len(events))
	p.lastErr = ""
	p.unsupported = p.tailer.Unsupported()
	p.lostBytes = p.tailer.LostBytes()
	p.mu.Unlock()
	// 事件已进入内存队列（随后由主循环写入本地状态/上报队列）后再确认游标。
	p.tailer.Commit()
}

func isHighPriority(ev model.BehaviorEvent) bool {
	return ev.Severity == model.Critical || ev.Severity == model.High
}

// enqueueLocked 按优先级入队：高危优先保留，低优先级满时淘汰最旧并计数。
func (p *auditPump) enqueueLocked(events []model.BehaviorEvent) {
	for _, ev := range events {
		if isHighPriority(ev) {
			// 高危队列满时先淘汰低优先级事件腾出空间。
			for len(p.highQueue) >= p.maxHigh && len(p.lowQueue) > 0 {
				p.lowQueue = p.lowQueue[1:]
				p.droppedLow++
			}
			if len(p.highQueue) >= p.maxHigh {
				p.highQueue = p.highQueue[1:]
				p.droppedHigh++
			}
			p.highQueue = append(p.highQueue, ev)
			continue
		}
		if len(p.lowQueue) >= p.maxLow {
			p.lowQueue = p.lowQueue[1:]
			p.droppedLow++
		}
		p.lowQueue = append(p.lowQueue, ev)
	}
}

func (p *auditPump) evaluate(execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent, deep bool) []model.BehaviorEvent {
	// 补齐 audit 事件的 ProcessKey（HostID + PID + StartTime），与 /proc 快照身份保持一致。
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
		// /proc/<pid>/fd + net 反查 socket 类型成本较高，压力下跳过，保留 audit 原始协议标签。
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
		parts = append(parts, "Agent 有界队列溢出丢弃普通事件 "+itoa64(p.droppedLow)+" 条、高危事件 "+itoa64(p.droppedHigh)+" 条")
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
