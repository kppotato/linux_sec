package agent

import (
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// TestBackgroundInFlightLimitAcrossGenerations 验证 P1：全局在途后台 I/O 并发上限跨轮次生效，
// 旧轮次慢磁盘操作未结束前新轮次不得叠加并发；不强制取消在途操作；
// 并统计在途数、最长执行耗时、跨轮次任务数与旧租约超时次数。
func TestBackgroundInFlightLimitAcrossGenerations(t *testing.T) {
	s := &backgroundScheduler{
		mode:            ModeNormal,
		roundAt:         time.Now(),
		roundWindow:     time.Minute,
		maxRoundEntries: 100,
		maxRoundRead:    1 << 20,
		maxRoundMS:      100000,
		maxInFlight:     2,
	}
	l1, ok := s.Reserve(bgTaskQuarantine, 1, 0, 25)
	if !ok {
		t.Fatal("首个在途任务应允许启动")
	}
	l2, ok := s.Reserve(bgTaskQuarantine, 1, 0, 25)
	if !ok {
		t.Fatal("第二个在途任务应允许启动")
	}
	s.BeginRound() // 新轮次有完整预算，但旧轮次两个慢操作仍在途
	if _, ok := s.Reserve(bgTaskQuarantine, 1, 0, 25); ok {
		t.Fatal("全局在途并发上限应跨轮次生效，禁止叠加慢磁盘 I/O")
	}
	inFlight, maxDur, cross := s.IOStats()
	if inFlight != 2 || maxDur != 0 || cross != 0 {
		t.Fatalf("在途统计异常: inFlight=%d maxDur=%d cross=%d", inFlight, maxDur, cross)
	}
	// 旧轮次慢操作完成（实际 60ms > 预估 25ms）：计入超时与跨轮次，释放一个在途槽位，但不污染新轮次预算。
	l1.Settle(0, 60*time.Millisecond)
	_, timeouts, _, _ := s.Stats()
	if timeouts != 1 {
		t.Fatalf("旧租约跨轮次实际超时也应计入超时次数: %d", timeouts)
	}
	inFlight, maxDur, cross = s.IOStats()
	if inFlight != 1 || maxDur != 60 || cross != 1 {
		t.Fatalf("跨轮次完成统计异常: inFlight=%d maxDur=%d cross=%d", inFlight, maxDur, cross)
	}
	// 释放后新轮次可启动新任务（受在途上限约束，不强行取消在途任务）。
	l3, ok := s.Reserve(bgTaskQuarantine, 1, 0, 25)
	if !ok {
		t.Fatal("在途槽位释放后新轮次应可启动任务")
	}
	l3.Release()
	l2.Release()
	if inFlight, _, _ := s.IOStats(); inFlight != 0 {
		t.Fatalf("全部任务结束后在途数应归零: %d", inFlight)
	}
	// 核心高危持久化始终不受在途并发上限限制。
	if l, ok := s.Reserve(bgTaskCriticalPersist, 1, 1<<20, 1000); !ok || l != nil {
		t.Fatal("核心高危持久化不得受非关键在途并发上限限制")
	}
}

// TestCooldownEvictionHealthUsesRecentWindow 验证 P2：健康告警根据"最近 5 分钟淘汰次数"判断，
// 一次历史淘汰不永久影响健康状态；同时上报缓存容量、当前有效冷却与最近淘汰时间。
func TestCooldownEvictionHealthUsesRecentWindow(t *testing.T) {
	oldFn := fsKeyFn
	resetQuarantineCooldowns()
	defer func() {
		fsKeyFn = oldFn
		resetQuarantineCooldowns()
	}()
	fsKeyFn = func(dir string) string { return "test-fs-recent:" + dir }
	dir := t.TempDir()
	markQuarantineMoveError(dir, moveErrUnsupported)
	cap, active, recent5m, lastAt := QuarantineCooldownStats()
	if cap != quarantineCooldownMaxEntries || active != 1 || recent5m != 0 || !lastAt.IsZero() {
		t.Fatalf("无淘汰时冷却快照异常: cap=%d active=%d recent=%d last=%v", cap, active, recent5m, lastAt)
	}
	// 注入 10 分钟前的历史淘汰：累计计数保留，但近期窗口与健康告警不受影响。
	quarantineCooldownMu.Lock()
	quarantineEvictionTimes = append(quarantineEvictionTimes, time.Now().Add(-10*time.Minute))
	quarantineLastEvictionAt = time.Now().Add(-10 * time.Minute)
	quarantineCooldownMu.Unlock()
	_, _, recent5m, lastAt = QuarantineCooldownStats()
	if recent5m != 0 || lastAt.IsZero() {
		t.Fatalf("历史淘汰应被近期窗口裁剪但保留最近时间: recent=%d last=%v", recent5m, lastAt)
	}
	cs := &model.CollectStatus{
		ProcessSource: model.SourceStatus{State: "ok"},
		FileSource:    model.SourceStatus{State: "ok"},
		NetworkSource: model.SourceStatus{State: "ok"},
		AuditSource:   model.SourceStatus{State: "ok"},
	}
	perf := &model.PerfStatus{Mode: string(ModeNormal), QuarantineCooldownEvictions: 1, QuarantineCooldownRecent5M: 0}
	_, reasons := EvaluateCollectHealth(cs, perf, false, false)
	if strings.Contains(strings.Join(reasons, "；"), "淘汰") {
		t.Fatalf("仅历史淘汰不应永久影响健康状态: %v", reasons)
	}
	// 最近 5 分钟内发生淘汰时进入健康告警。
	quarantineCooldownMu.Lock()
	quarantineEvictionTimes = append(quarantineEvictionTimes, time.Now())
	quarantineLastEvictionAt = time.Now()
	quarantineCooldownMu.Unlock()
	_, _, recent5m, _ = QuarantineCooldownStats()
	if recent5m != 1 {
		t.Fatalf("最近 5 分钟淘汰次数应为 1: %d", recent5m)
	}
	perf.QuarantineCooldownRecent5M = recent5m
	_, reasons = EvaluateCollectHealth(cs, perf, false, false)
	if !strings.Contains(strings.Join(reasons, "；"), "淘汰") {
		t.Fatalf("近期淘汰应进入健康告警: %v", reasons)
	}
}
