package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// TestBackgroundLeaseGenerationDoesNotPolluteNewRound 验证 P1：租约绑定预算轮次 generation，
// 跨轮次 Settle/Release 只更新累计统计，不扣减/释放新一轮的预算计数。
func TestBackgroundLeaseGenerationDoesNotPolluteNewRound(t *testing.T) {
	s := &backgroundScheduler{
		mode:            ModeNormal,
		roundAt:         time.Now(),
		roundWindow:     time.Minute,
		maxRoundEntries: 10,
		maxRoundRead:    10,
		maxRoundMS:      1000,
	}
	l1, ok := s.Reserve(bgTaskQuarantine, 1, 8, 100)
	if !ok {
		t.Fatal("第一轮应允许预留 8 字节")
	}
	s.BeginRound() // 新轮次：generation 递增
	// 旧租约的 ReserveRead 应返回 0，不能向新轮次申请预算。
	if got := l1.ReserveRead(4); got != 0 {
		t.Fatalf("旧轮次租约不得向新轮次申请读取预算: got=%d", got)
	}
	l2, ok := s.Reserve(bgTaskQuarantine, 1, 8, 100)
	if !ok {
		t.Fatal("旧轮次预留不应占用新轮次预算")
	}
	// 旧租约结算：只更新累计统计，不修改新轮次计数。
	l1.Settle(4, 20*time.Millisecond)
	l1.Release()
	_, _, totalRead, totalDur := s.Stats()
	if totalRead < 4 || totalDur <= 0 {
		t.Fatalf("旧租约仍应更新累计 I/O 统计: read=%d dur=%d", totalRead, totalDur)
	}
	if _, ok := s.Reserve(bgTaskQuarantine, 0, 3, 0); ok {
		t.Fatal("旧租约结算不得释放新轮次预算（新轮次已占用 8/10 字节）")
	}
	if s.roundEntries != 1 || s.roundReadBytes != 8 {
		t.Fatalf("新轮次计数被旧租约污染: entries=%d read=%d", s.roundEntries, s.roundReadBytes)
	}
	l2.Settle(0, 10*time.Millisecond) // 实际未读取，按真实量结算释放预留
	if _, ok := s.Reserve(bgTaskQuarantine, 0, 10, 0); !ok {
		t.Fatal("新轮次租约结算后应释放本轮预算")
	}
}

// TestQuarantineHashMidReadFailureMetadata 验证 P2：哈希预留成功后，文件读取中途失败的元数据
// 准确记录真实读取字节与失败原因，且不影响已完成的原子隔离。
func TestQuarantineHashMidReadFailureMetadata(t *testing.T) {
	withBackgroundMode(t, ModeNormal)
	oldCopy := hashCopyFn
	hashCopyFn = func(dst io.Writer, src io.Reader) (int64, error) {
		n, err := io.CopyN(dst, src, 12)
		if err != nil {
			return n, err
		}
		return n, errors.New("磁盘读取中途失败")
	}
	defer func() { hashCopyFn = oldCopy }()
	dir := t.TempDir()
	src := filepath.Join(dir, "wal-midread.json")
	if err := os.WriteFile(src, []byte(strings.Repeat("A", 200)), 0o600); err != nil {
		t.Fatal(err)
	}
	res := quarantineFile("wal", src, filepath.Join(dir, "quarantine"), "读取中途失败测试", syncDirFn)
	if !res.Moved || res.Err == nil {
		t.Fatalf("哈希读取失败应保留隔离移动并上报错误: %+v", res)
	}
	if res.HashReadBytes != 12 {
		t.Fatalf("应记录真实读取字节数 12: %d", res.HashReadBytes)
	}
	meta := readQuarantineMeta(t, res.Path+".meta.json")
	if !meta.SHA256Incomplete || meta.SHA256Reason != hashReasonReadError ||
		meta.SHA256Bytes != 0 || meta.SHA256ReadBytes != 12 || meta.SHA256 != "" {
		t.Fatalf("读取中途失败元数据不准确: %+v", meta)
	}
}

// TestQuarantineCooldownEvictionMetric 验证 P2：冷却表达到上限提前淘汰有效条目时累计次数并进入健康告警，
// 不把缓存淘汰误认为文件系统已恢复。
func TestQuarantineCooldownEvictionMetric(t *testing.T) {
	oldFn := fsKeyFn
	oldCount := atomic.SwapInt64(&quarantineUnsupportedCount, 0)
	resetQuarantineCooldowns()
	defer func() {
		fsKeyFn = oldFn
		atomic.StoreInt64(&quarantineUnsupportedCount, oldCount)
		resetQuarantineCooldowns()
	}()
	var seq int64
	fsKeyFn = func(string) string { return fmt.Sprintf("test-fs-evict-%d", atomic.AddInt64(&seq, 1)) }
	dir := t.TempDir()
	for i := 0; i < quarantineCooldownMaxEntries+10; i++ {
		markQuarantineMoveError(dir, moveErrUnsupported)
	}
	if n := QuarantineCooldownFSCount(); n > quarantineCooldownMaxEntries {
		t.Fatalf("冷却表应受上限约束: %d", n)
	}
	if got := QuarantineCooldownEvictions(); got != 10 {
		t.Fatalf("应统计 10 次提前淘汰有效冷却项: %d", got)
	}
	cs := &model.CollectStatus{
		ProcessSource: model.SourceStatus{State: "ok"},
		FileSource:    model.SourceStatus{State: "ok"},
		NetworkSource: model.SourceStatus{State: "ok"},
		AuditSource:   model.SourceStatus{State: "ok"},
	}
	perf := &model.PerfStatus{Mode: string(ModeNormal), QuarantineCooldownEvictions: QuarantineCooldownEvictions(), QuarantineCooldownRecent5M: 1}
	_, reasons := EvaluateCollectHealth(cs, perf, false, false)
	if !strings.Contains(strings.Join(reasons, "；"), "淘汰") {
		t.Fatalf("冷却缓存提前淘汰应进入健康告警: %v", reasons)
	}
}

// TestProductionDefaultBackgroundBudgetIntegration 验证 P2：在不修改默认预算配置的集成环境下，
// 生产默认参数（500ms/1s、16MB、4096 条目）下的 WAL/spool 隔离与高危持久化调用路径均正常。
func TestProductionDefaultBackgroundBudgetIntegration(t *testing.T) {
	prod := newProductionBackgroundScheduler()
	if prod.maxRoundMS != defaultBackgroundMaxMS || prod.roundWindow != defaultBackgroundRoundWin ||
		prod.maxRoundRead != defaultBackgroundMaxRead || prod.maxRoundEntries != defaultBackgroundMaxEntries {
		t.Fatalf("集成调度器未使用生产默认预算: %+v", prod)
	}
	withBackgroundScheduler(t, prod)
	dir := t.TempDir()
	walDir := filepath.Join(dir, "wal")
	if err := os.MkdirAll(walDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("wal-%019d-000001-bad.json", i)
		if err := os.WriteFile(filepath.Join(walDir, name), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w := newEventWAL(walDir)
	// 高危及持久化路径不受非关键后台预算限制。
	n, err := w.WriteBatch([]model.BehaviorEvent{{
		Time:     time.Now().UTC(),
		Rule:     "BEH-INTEGRATION",
		Severity: model.Critical,
		Target:   "production-budget",
		Detail:   "high-risk persistence",
	}})
	if err != nil || n != 1 {
		t.Fatalf("生产默认预算下高危 WAL 写入不得被阻塞: n=%d err=%v", n, err)
	}
	b := w.Backlog()
	if b.Quarantined != 3 || b.Pending != 1 || b.Corrupted != 3 {
		t.Fatalf("生产默认预算下损坏 WAL 隔离与高危保留异常: %+v", b)
	}
	resetSpoolIndexes()
	spoolDir := filepath.Join(dir, "spool")
	if err := os.MkdirAll(spoolDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		name := fmt.Sprintf("anomaly-%019d-000001-bad.json", i)
		if err := os.WriteFile(filepath.Join(spoolDir, name), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st := spoolSnapshot(spoolDir)
	if st.Pending != 0 || SpoolQuarantined() < 2 {
		t.Fatalf("生产默认预算下 spool 损坏文件隔离异常: %+v", st)
	}
}
