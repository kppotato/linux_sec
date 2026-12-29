package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// TestWALStartupScanQuarantineBudget 验证 P1-1：启动索引扫描同样受单轮隔离数量预算约束，
// 超出预算的异常文件保留索引（计入容量），由后续 Pending 轮次继续隔离。
func TestWALStartupScanQuarantineBudget(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const total = 20
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("wal-00000000000000000%02d-000001-%08x.json", i, i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{bad"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w := newEventWAL(dir)
	b := w.Backlog()
	if b.Quarantined != walQuarantineRetryPerRound {
		t.Fatalf("启动扫描单轮最多隔离 %d 个异常文件，实际 %d", walQuarantineRetryPerRound, b.Quarantined)
	}
	if b.Pending != total-walQuarantineRetryPerRound || b.Bytes <= 0 {
		t.Fatalf("超出预算的异常文件应保留索引并计入容量: %+v", b)
	}
	for i := 0; i < 5 && w.Backlog().Pending > 0; i++ {
		_ = w.Pending(0, nil)
	}
	b = w.Backlog()
	if b.Pending != 0 || b.Quarantined != total || b.Bytes != 0 {
		t.Fatalf("后续轮次应继续隔离直至全部处理: %+v", b)
	}
}

// TestWALStartupHashBudgetMarksIncomplete 验证 P1-1：启动扫描哈希总字节受预算约束，
// 超预算文件仍移动隔离但标记 sha256_incomplete（不阻塞、不重复移动证据）。
func TestWALStartupHashBudgetMarksIncomplete(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := []byte(strings.Repeat("q", 600))
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("wal-00000000000000000%d-000001-%08x.json", i, i)
		if err := os.WriteFile(filepath.Join(dir, name), payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldBudget := walQuarantineHashBudgetPerRound
	walQuarantineHashBudgetPerRound = 1000
	defer func() { walQuarantineHashBudgetPerRound = oldBudget }()
	w := newEventWAL(dir)
	b := w.Backlog()
	if b.Quarantined != 3 || b.Pending != 0 {
		t.Fatalf("哈希预算不足时仍应移动隔离（数量预算内）: %+v", b)
	}
	incomplete := 0
	entries, err := os.ReadDir(filepath.Join(dir, "quarantine"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".meta.json") {
			meta := readQuarantineMeta(t, filepath.Join(dir, "quarantine", e.Name()))
			if meta.SHA256Incomplete {
				incomplete++
			}
		}
	}
	if incomplete < 2 {
		t.Fatalf("超哈希预算的文件应标记 sha256_incomplete，实际 %d/3", incomplete)
	}
}

// TestWALPendingCorruptDefersQuarantineToBudget 验证 P1-2：Pending 正常读取循环发现损坏文件时
// 只标记 pendingQuarantine，不在本轮直接隔离；由下一轮独立隔离调度器按预算处理。
func TestWALPendingCorruptDefersQuarantineToBudget(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	w := newEventWAL(dir)
	ev := model.BehaviorEvent{EventID: "defer-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	if err := w.Write(ev); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	path := w.entries["defer-1"].path
	w.mu.Unlock()
	if err := os.WriteFile(path, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if evs := w.Pending(0, nil); len(evs) != 0 {
		t.Fatalf("损坏文件不应产出事件: %d", len(evs))
	}
	b := w.Backlog()
	if b.Quarantined != 0 || b.Pending != 1 {
		t.Fatalf("正常读取循环不应直接隔离损坏文件: %+v", b)
	}
	_ = w.Pending(0, nil)
	b = w.Backlog()
	if b.Quarantined != 1 || b.Pending != 0 || b.Bytes != 0 {
		t.Fatalf("下一轮隔离调度器应完成隔离并释放容量: %+v", b)
	}
}

// TestSpoolStartupScanQuarantineBudget 验证 P1-1：spool 启动/校准扫描同样受隔离数量预算约束，
// 超出预算的损坏文件保留容量索引，后续轮次继续隔离。
func TestSpoolStartupScanQuarantineBudget(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	const total = 20
	for i := 0; i < total; i++ {
		p := filepath.Join(dir, fmt.Sprintf("anomaly-%02d.json", i))
		if err := os.WriteFile(p, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	beforeQ := SpoolQuarantined()
	st := spoolSnapshot(dir)
	if SpoolQuarantined()-beforeQ != spoolQuarantinePerRound {
		t.Fatalf("spool 启动扫描单轮最多隔离 %d 个，实际 %d", spoolQuarantinePerRound, SpoolQuarantined()-beforeQ)
	}
	if st.Pending != total-spoolQuarantinePerRound || st.Bytes <= 0 {
		t.Fatalf("超预算损坏文件应保留容量索引: %+v", st)
	}
	idx := spoolIndexFor(dir)
	for round := 0; round < 4 && spoolSnapshot(dir).Pending > 0; round++ {
		idx.mu.Lock()
		idx.lastCalib = time.Now().Add(-2 * spoolCalibrateInterval)
		idx.mu.Unlock()
	}
	st = spoolSnapshot(dir)
	if st.Pending != 0 || SpoolQuarantined()-beforeQ != total {
		t.Fatalf("后续校准轮次应继续隔离直至全部处理: %+v q=%d", st, SpoolQuarantined()-beforeQ)
	}
}

// TestRenameFallbackRollbackOnRemoveFailure 验证降级移动在"硬链接成功但删除源文件失败"时回滚隔离副本，
// 避免源文件与隔离副本同时存在导致反复产生隔离副本。
func TestRenameFallbackRollbackOnRemoveFailure(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.json")
	dst := filepath.Join(dir, "dst.json")
	if err := os.WriteFile(src, []byte("evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := removeFileFn
	calls := 0
	removeFileFn = func(p string) error {
		calls++
		if calls == 1 {
			return errors.New("injected remove src failure")
		}
		return orig(p)
	}
	defer func() { removeFileFn = orig }()
	if err := renameNoReplaceFallback(src, dst); err == nil {
		t.Fatalf("删除源文件失败时应返回错误")
	}
	if calls < 2 {
		t.Fatalf("应尝试回滚刚创建的隔离副本: calls=%d", calls)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("源文件应保留: %v", err)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("回滚后不应残留隔离副本: err=%v", err)
	}
	// 恢复后重试成功且不产生额外副本。
	removeFileFn = orig
	if err := renameNoReplaceFallback(src, dst); err != nil {
		t.Fatalf("恢复后重试应成功: %v", err)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("成功后源文件应已移除: %v", err)
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("成功后隔离副本应存在: %v", err)
	}
}

// TestRenameFallbackNoOverwrite 验证降级方案目标已存在时返回存在错误且不覆盖。
func TestRenameFallbackNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "s.json")
	dst := filepath.Join(dir, "d.json")
	if err := os.WriteFile(src, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := renameNoReplaceFallback(src, dst); !os.IsExist(err) {
		t.Fatalf("目标已存在应返回存在错误: %v", err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "old" {
		t.Fatalf("不得覆盖已有目标: %q", got)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("失败时源文件应保留: %v", err)
	}
}
