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

// auditPump 后台增量消费 auditd 日志：每 1s 读取新增日志 → 解析 → 套规则 → 入有界队列，
// 主循环 Drain 后随本轮上报。队列满时暂停消费且不提交游标（不丢事件），日志解析与主循环解耦。
type auditPump struct {
	mu          sync.Mutex
	tailer      *behavior.AuditTailer
	root        *fsutil.Root
	hostID      string
	queue       []model.BehaviorEvent
	maxQueue    int
	eventsTotal int64
	lastErr     string
	unsupported int64
	lostBytes   int64
}

func newAuditPump(root *fsutil.Root, hostID string, tailer *behavior.AuditTailer) *auditPump {
	return &auditPump{tailer: tailer, root: root, hostID: hostID, maxQueue: 4096}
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

// pollOnce 执行一轮增量读取与规则评估；有界队列接近满时直接返回（背压，不推进游标）。
func (p *auditPump) pollOnce() {
	if p == nil || p.tailer == nil {
		return
	}
	p.mu.Lock()
	full := len(p.queue) > p.maxQueue-128
	p.mu.Unlock()
	if full {
		return
	}
	execs, files, nets, err := p.tailer.Poll()
	if err != nil {
		p.mu.Lock()
		p.lastErr = err.Error()
		p.mu.Unlock()
		return
	}
	events := p.evaluate(execs, files, nets)
	p.mu.Lock()
	p.queue = append(p.queue, events...)
	if len(p.queue) > p.maxQueue {
		p.queue = p.queue[len(p.queue)-p.maxQueue:]
	}
	p.eventsTotal += int64(len(events))
	p.lastErr = ""
	p.unsupported = p.tailer.Unsupported()
	p.lostBytes = p.tailer.LostBytes()
	p.mu.Unlock()
	// 事件已进入内存队列（随后由主循环写入本地状态/上报队列）后再确认游标。
	p.tailer.Commit()
}

func (p *auditPump) evaluate(execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent) []model.BehaviorEvent {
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
		behavior.ResolveNetProto(p.root, &nets[i])
	}
	out = append(out, behavior.EvaluateNetEvents(nets, p.hostID)...)
	return out
}

// Drain 取走队列中的全部事件。
func (p *auditPump) Drain() []model.BehaviorEvent {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.queue) == 0 {
		return nil
	}
	out := make([]model.BehaviorEvent, len(p.queue))
	copy(out, p.queue)
	p.queue = nil
	return out
}

// Status 返回 audit 采集状态：是否正常、原因（未知架构/日志缺口/错误）与累计事件数。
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
