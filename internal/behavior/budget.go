package behavior

import "time"

// DefaultScanBudget 默认单轮 /proc 扫描时间预算。
// 超过预算立即停止本轮扫描，保证采集器自身不会在进程数暴涨时拖慢业务。
const DefaultScanBudget = 150 * time.Millisecond

// ScanBudget 单轮扫描预算：时间与条目数双上限，任一触顶即停止。
// nil 预算表示不额外限制（仅用于离线测试与兼容旧调用）。
type ScanBudget struct {
	deadline  time.Time
	maxItems  int
	items     int
	truncated bool
}

// NewScanBudget 创建扫描预算；maxDuration<=0 使用 DefaultScanBudget，maxItems<=0 表示不限条目。
func NewScanBudget(maxDuration time.Duration, maxItems int) *ScanBudget {
	if maxDuration <= 0 {
		maxDuration = DefaultScanBudget
	}
	return &ScanBudget{
		deadline: time.Now().Add(maxDuration),
		maxItems: maxItems,
	}
}

// NewScanBudgetWithDeadline 以指定截止时间创建预算（便于上层统一控制多个阶段）。
func NewScanBudgetWithDeadline(deadline time.Time, maxItems int) *ScanBudget {
	return &ScanBudget{deadline: deadline, maxItems: maxItems}
}

// Allow 检查本轮是否还能处理一个条目；允许时计数 +1。
// 任一上限触顶都返回 false 并标记 truncated。
func (b *ScanBudget) Allow() bool {
	if b == nil {
		return true
	}
	if !b.deadline.IsZero() && time.Now().After(b.deadline) {
		b.truncated = true
		return false
	}
	if b.maxItems > 0 && b.items >= b.maxItems {
		b.truncated = true
		return false
	}
	b.items++
	return true
}

// Deadline 返回本轮扫描截止时间（零值表示不限）。
func (b *ScanBudget) Deadline() time.Time {
	if b == nil {
		return time.Time{}
	}
	return b.deadline
}

// Expired 判断时间预算是否已耗尽。
func (b *ScanBudget) Expired() bool {
	if b == nil || b.deadline.IsZero() {
		return false
	}
	return time.Now().After(b.deadline)
}

// Truncated 判断本轮是否因预算触顶而提前结束。
func (b *ScanBudget) Truncated() bool {
	return b != nil && b.truncated
}

// Items 返回已处理的条目数。
func (b *ScanBudget) Items() int {
	if b == nil {
		return 0
	}
	return b.items
}
