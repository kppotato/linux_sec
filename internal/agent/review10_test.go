package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestMain 为单元测试放宽全局默认后台调度器的跨用例累计耗时上限：
// 生产环境默认严格限制（500ms/1s 窗口），并由专用测试独立构造 scheduler 验证严格预算；
// 避免多个不相关用例共享同一时间窗口造成偶发失败。
func TestMain(m *testing.M) {
	defaultBackground.mu.Lock()
	defaultBackground.maxRoundMS = 1 << 40
	defaultBackground.roundWindow = time.Hour
	defaultBackground.mu.Unlock()
	os.Exit(m.Run())
}

// withBackgroundScheduler 测试辅助：临时替换默认后台调度器并在结束时恢复。
func withBackgroundScheduler(t *testing.T, s *backgroundScheduler) {
	t.Helper()
	prev := defaultBackground
	defaultBackground = s
	t.Cleanup(func() { defaultBackground = prev })
}

// TestBackgroundBudgetConcurrentReserveStrict 验证 P1-1：并发任务在同一把锁内检查并预留读取预算，
// 不会因"先检查后扣减"竞态突破单轮上限；核心高危持久化不受非关键预算约束。
func TestBackgroundBudgetConcurrentReserveStrict(t *testing.T) {
	withBackgroundMode(t, ModeNormal)
	s := &backgroundScheduler{
		mode:            ModeNormal,
		roundAt:         time.Now(),
		roundWindow:     time.Minute,
		maxRoundEntries: 1024,
		maxRoundRead:    4 << 20,
		maxRoundMS:      60000,
	}
	const workers = 32
	const reserve = 1 << 20
	var granted int64
	var wg sync.WaitGroup
	leases := make([]*backgroundLease, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			l, ok := s.Reserve(bgTaskQuarantine, 1, reserve, 1)
			if ok {
				atomic.AddInt64(&granted, 1)
				leases[idx] = l
			}
		}(i)
	}
	wg.Wait()
	if got := atomic.LoadInt64(&granted); got != 4 {
		t.Fatalf("并发预留应严格限制在 4 个 1MB 任务，实际 %d", got)
	}
	// 核心高危持久化即使非关键预算耗尽也必须放行。
	if l, ok := s.Reserve(bgTaskCriticalPersist, 1, 8<<20, 1000); !ok || l.ReserveRead(8<<20) != 8<<20 {
		t.Fatal("高危持久化不得受非关键后台 I/O 预算限制")
	}
	// 释放部分额度后，等待中的任务可继续；结算按真实读取量释放未用预留。
	for _, l := range leases {
		if l != nil {
			l.Settle(0, time.Millisecond) // 失败/未读取：释放全部 1MB 预留
		}
	}
	l, ok := s.Reserve(bgTaskQuarantine, 1, 4<<20, 1)
	if !ok {
		t.Fatal("结算释放未用额度后应允许再预留")
	}
	l.Release()
}

// TestBackgroundDurationBudgetStrict 验证 P1-2：maxRoundMS 真正限制任务耗时，
// 任务开始前按剩余时间预算拒绝/延迟，记录超时与延迟次数，结算后恢复可用额度。
func TestBackgroundDurationBudgetStrict(t *testing.T) {
	withBackgroundMode(t, ModeNormal)
	s := &backgroundScheduler{
		mode:            ModeNormal,
		roundAt:         time.Now(),
		roundWindow:     time.Minute,
		maxRoundEntries: 100,
		maxRoundRead:    16 << 20,
		maxRoundMS:      100,
	}
	l1, ok := s.Reserve(bgTaskQuarantine, 1, 0, 60)
	if !ok || s.RemainingMS() != 40 {
		t.Fatalf("首个任务应预留 60ms，剩余 40ms，实际 remaining=%d", s.RemainingMS())
	}
	if _, ok := s.Reserve(bgTaskQuarantine, 1, 0, 100); ok {
		t.Fatal("剩余时间不足时应拒绝新任务")
	}
	if s.AllowMore() != true {
		t.Fatal("仍有 40ms 剩余时间预算时应允许继续")
	}
	l2, ok := s.Reserve(bgTaskQuarantine, 1, 0, 40)
	if !ok || s.AllowMore() {
		t.Fatal("用尽剩余时间后应继续允许当前任务但阻止后续任务")
	}
	_, timeouts, _, _ := s.Stats()
	if timeouts == 0 {
		t.Fatal("时间预算不足应计入超时次数")
	}
	l2.Release()
	l1.Settle(0, 20*time.Millisecond) // 实际仅用 20ms，释放 40ms 未用预留
	if s.RemainingMS() != 80 {
		t.Fatalf("结算后剩余时间预算应为 80ms，实际 %d", s.RemainingMS())
	}
	if _, ok := s.Reserve(bgTaskQuarantine, 1, 0, 50); !ok {
		t.Fatal("结算释放未用时间额度后应允许新任务")
	}
}

// TestQuarantineHashBudgetDoesNotBlockMove 验证 P1-3：哈希预算不足绝不阻止文件隔离，
// 只缩短/跳过 SHA256 并在元数据标记 sha256_incomplete 与 budget_exhausted。
func TestQuarantineHashBudgetDoesNotBlockMove(t *testing.T) {
	s := &backgroundScheduler{
		mode:            ModeNormal,
		roundAt:         time.Now(),
		roundWindow:     time.Minute,
		maxRoundEntries: 100,
		maxRoundRead:    10, // 后台读取预算仅 10 字节，远小于 maxHash
		maxRoundMS:      5000,
	}
	withBackgroundScheduler(t, s)
	dir := t.TempDir()
	qdir := filepath.Join(dir, "quarantine")
	src := filepath.Join(dir, "wal-bad.json")
	if err := os.WriteFile(src, []byte(strings.Repeat("X", 200)), 0o600); err != nil {
		t.Fatal(err)
	}
	// 调用方请求 8MB 哈希上限，但本轮后台读取预算仅剩 10 字节。
	res := quarantineFileLimit("wal", src, qdir, "哈希预算不足测试", syncDirFn, quarantineHashMaxBytes)
	if !res.Moved || res.Err != nil {
		t.Fatalf("哈希预算不足仍必须完成文件隔离: %+v", res)
	}
	if res.HashReadBytes > 10 {
		t.Fatalf("实际哈希读取不得突破后台预算: %d > 10", res.HashReadBytes)
	}
	meta := readQuarantineMeta(t, res.Path+".meta.json")
	if !meta.SHA256Incomplete || meta.SHA256Reason != hashReasonBudget || meta.SHA256 != "" || meta.SHA256Bytes != 0 {
		t.Fatalf("哈希应标记预算不足: %+v", meta)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("原文件应已移出活跃目录: %v", err)
	}
}

// TestQuarantineHashFailureReasonAccurate 验证 P2-1：哈希打开/读取失败时元数据准确标记不完整，
// 并区分文件被替换、权限不足、读取错误、非普通文件、预算不足与超限。
func TestQuarantineHashFailureReasonAccurate(t *testing.T) {
	if got := classifyHashFailure(os.ErrNotExist); got != hashReasonReplaced {
		t.Fatalf("文件消失/被替换应分类为 file_replaced: %s", got)
	}
	if got := classifyHashFailure(errors.New("拒绝打开 reparse point / 符号链接")); got != hashReasonReplaced {
		t.Fatalf("reparse point 应分类为 file_replaced: %s", got)
	}
	if got := classifyHashFailure(&os.PathError{Op: "open", Err: os.ErrPermission}); got != hashReasonPermission {
		t.Fatalf("权限错误应分类为 permission: %s", got)
	}
	if got := classifyHashFailure(&os.PathError{Op: "read", Err: errors.New("io")}); got != hashReasonReadError {
		t.Fatalf("读取错误应分类为 read_error: %s", got)
	}
	withBackgroundMode(t, ModeNormal)
	// 注入哈希阶段打开失败（模拟 Lstat 后、哈希前普通文件被替换为符号链接）。
	oldOpen := openNoFollowFn
	openNoFollowFn = func(string) (*os.File, error) { return nil, os.ErrNotExist }
	defer func() { openNoFollowFn = oldOpen }()
	dir := t.TempDir()
	src := filepath.Join(dir, "wal-replaced.json")
	if err := os.WriteFile(src, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := quarantineFile("wal", src, filepath.Join(dir, "quarantine"), "替换测试", syncDirFn)
	if !res.Moved {
		t.Fatalf("哈希失败不得影响隔离移动: %+v", res)
	}
	meta := readQuarantineMeta(t, res.Path+".meta.json")
	if meta.SHA256 != "" || !meta.SHA256Incomplete || meta.SHA256Reason != hashReasonReplaced || meta.SHA256Bytes != 0 {
		t.Fatalf("打开失败应准确标记 file_replaced 而非看似完整: %+v", meta)
	}
}

// TestQuarantineCooldownSweepAndBound 验证 P2-2：按文件系统维度的冷却表清理过期项、
// 限制最大缓存数量并统计当前冷却文件系统数量。
func TestQuarantineCooldownSweepAndBound(t *testing.T) {
	oldFn := fsKeyFn
	oldCount := atomic.SwapInt64(&quarantineUnsupportedCount, 0)
	resetQuarantineCooldowns()
	defer func() {
		fsKeyFn = oldFn
		atomic.StoreInt64(&quarantineUnsupportedCount, oldCount)
		resetQuarantineCooldowns()
	}()
	var seq int64
	fsKeyFn = func(string) string {
		return fmt.Sprintf("test-fs-%d", atomic.AddInt64(&seq, 1))
	}
	dir := t.TempDir()
	for i := 0; i < quarantineCooldownMaxEntries+50; i++ {
		markQuarantineMoveError(dir, moveErrUnsupported)
	}
	if n := QuarantineCooldownFSCount(); n > quarantineCooldownMaxEntries {
		t.Fatalf("冷却表应限制最大缓存条目数: %d > %d", n, quarantineCooldownMaxEntries)
	}
	// 注入过期项，查询时顺带清理。
	quarantineCooldownMu.Lock()
	quarantineCooldown["expired-fs"] = time.Now().Add(-time.Minute)
	quarantineCooldownMu.Unlock()
	if n := QuarantineCooldownFSCount(); n > quarantineCooldownMaxEntries {
		t.Fatalf("过期项应被清理: %d", n)
	}
	quarantineCooldownMu.Lock()
	_, exists := quarantineCooldown["expired-fs"]
	quarantineCooldownMu.Unlock()
	if exists {
		t.Fatal("过期文件系统冷却项应已清理")
	}
}
