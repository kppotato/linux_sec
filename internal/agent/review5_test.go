package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// TestWALDuplicateQuarantineFailureKeptButNotEmitted 验证 P1-1：重复 EventID 文件隔离失败时
// 建立独立 duplicate 索引项计入容量、后续重试隔离，但绝不作为正常事件重复输出。
func TestWALDuplicateQuarantineFailureKeptButNotEmitted(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	w0 := newEventWAL(dir)
	ev := model.BehaviorEvent{EventID: "dup-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	if err := w0.Write(ev); err != nil {
		t.Fatal(err)
	}
	w0.mu.Lock()
	origPath := w0.entries["dup-1"].path
	w0.mu.Unlock()
	raw, err := os.ReadFile(origPath)
	if err != nil {
		t.Fatal(err)
	}
	dupPath := filepath.Join(dir, "wal-0000000000000000001-000002-dupdupdup.json")
	if err := os.WriteFile(dupPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	blocker := blockQuarantineDir(t, dir)
	w := newEventWAL(dir)
	b := w.Backlog()
	if b.Pending != 2 {
		t.Fatalf("重复文件隔离失败应保留独立索引项: pending=%d", b.Pending)
	}
	if b.Bytes < int64(len(raw))*2 {
		t.Fatalf("重复文件应计入 WAL 实际容量占用: bytes=%d want>=%d", b.Bytes, len(raw)*2)
	}
	if b.QuarantineFailed == 0 || b.Quarantined != 0 {
		t.Fatalf("应计入隔离失败: %+v", b)
	}
	// 只输出 1 条正常事件，绝不重复输出重复文件。
	if evs := w.Pending(0, nil); len(evs) != 1 {
		t.Fatalf("重复文件不得作为正常事件输出: got %d", len(evs))
	}
	if pending, _, _, _, _ := w.Stats(); pending != 2 {
		t.Fatalf("隔离失败时重复条目应保留: pending=%d", pending)
	}
	// 解除阻塞后重试隔离成功：重复条目移除，仅剩 1 条正常事件。
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if evs := w.Pending(0, nil); len(evs) != 1 {
		t.Fatalf("重试隔离后仍只应输出 1 条事件: %d", len(evs))
	}
	b = w.Backlog()
	if b.Pending != 1 || b.Quarantined != 1 || b.Bytes != int64(len(raw)) {
		t.Fatalf("重复文件隔离成功后应释放容量: %+v", b)
	}
}

// TestQuarantineHashStreamingLimit 验证 P1-2：SHA256 流式限量计算，超限标记 sha256_incomplete 且不阻塞隔离。
func TestQuarantineHashStreamingLimit(t *testing.T) {
	oldLimit := quarantineHashMaxBytes
	quarantineHashMaxBytes = 1024
	defer func() { quarantineHashMaxBytes = oldLimit }()
	dir := t.TempDir()
	src := filepath.Join(dir, "big.json")
	if err := os.WriteFile(src, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	res := quarantineFile("wal", src, filepath.Join(dir, "quarantine"), "测试超限", syncDirFn)
	if !res.Moved || res.Err != nil {
		t.Fatalf("哈希超限不应阻塞隔离: %+v", res)
	}
	meta := readQuarantineMeta(t, res.Path+".meta.json")
	if !meta.SHA256Incomplete || meta.SHA256 != "" || meta.SHA256Bytes != 0 || meta.SHA256ReadBytes != 1024 || meta.Size != 4096 {
		t.Fatalf("超限应标记 sha256_incomplete 并区分有效哈希字节与实际读取字节: %+v", meta)
	}
	if meta.SHA256DurationMS < 0 {
		t.Fatalf("应记录哈希耗时: %+v", meta)
	}
	// 小文件应得到完整哈希与耗时统计。
	src2 := filepath.Join(dir, "small.json")
	if err := os.WriteFile(src2, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	res2 := quarantineFile("spool", src2, filepath.Join(dir, "quarantine"), "测试", syncDirFn)
	meta2 := readQuarantineMeta(t, res2.Path+".meta.json")
	if meta2.SHA256Incomplete || meta2.SHA256 != sha256Hex([]byte("{broken")) || meta2.SHA256Bytes != int64(len("{broken")) {
		t.Fatalf("小文件应得到完整哈希: %+v", meta2)
	}
}

// TestQuarantineNotFoundRemovesWALIndex 验证 P1-3：WAL 文件已被外部删除时从索引移除并记录外部缺失，
// 不永久保留索引、不算隔离成功、也不算正常 ACK。
func TestQuarantineNotFoundRemovesWALIndex(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	w := newEventWAL(dir)
	ev := model.BehaviorEvent{EventID: "gone-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	if err := w.Write(ev); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	path := w.entries["gone-1"].path
	w.mu.Unlock()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if evs := w.Pending(0, nil); len(evs) != 0 {
		t.Fatalf("文件已不存在不应产出事件: %d", len(evs))
	}
	// 第一轮仅标记待隔离；下一轮独立隔离调度器发现文件不存在后从索引移除并计外部缺失。
	_ = w.Pending(0, nil)
	pending, _, _, acked, _ := w.Stats()
	b := w.Backlog()
	if pending != 0 || b.Bytes != 0 {
		t.Fatalf("文件不存在时应从索引移除并释放容量: pending=%d bytes=%d", pending, b.Bytes)
	}
	if b.Missing != 1 || b.Quarantined != 0 || b.QuarantineFailed != 0 {
		t.Fatalf("应计入 wal_missing_total 且不算隔离成功/失败: %+v", b)
	}
	if acked != 0 {
		t.Fatalf("文件不存在不得当作正常 ACK: acked=%d", acked)
	}
	// 直接调用 quarantineFile 对不存在文件返回 NotFound。
	res := quarantineFile("wal", filepath.Join(dir, "no-such.json"), filepath.Join(dir, "quarantine"), "x", syncDirFn)
	if !res.NotFound || res.Moved || res.Err != nil {
		t.Fatalf("不存在文件应返回 NotFound: %+v", res)
	}
}

// TestQuarantineTargetCollisionPreservesExisting 验证 P2-2：隔离目标已存在时不覆盖已有证据，
// 使用唯一名称；Stat 返回非 NotExist 错误时禁止继续 rename。
func TestQuarantineTargetCollisionPreservesExisting(t *testing.T) {
	dir := t.TempDir()
	qdir := filepath.Join(dir, "quarantine")
	if err := os.MkdirAll(qdir, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "wal-dup.json")
	if err := os.WriteFile(src, []byte("new-evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(qdir, "wal-dup.json")
	if err := os.WriteFile(existing, []byte("old-evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := quarantineFile("wal", src, qdir, "冲突测试", syncDirFn)
	if !res.Moved || res.Err != nil {
		t.Fatalf("冲突时应使用唯一名称完成隔离: %+v", res)
	}
	if filepath.Clean(res.Path) == filepath.Clean(existing) {
		t.Fatalf("不得覆盖已有隔离证据")
	}
	if got, _ := os.ReadFile(existing); string(got) != "old-evidence" {
		t.Fatalf("已有隔离文件内容被改动: %q", got)
	}
	if got, _ := os.ReadFile(res.Path); string(got) != "new-evidence" {
		t.Fatalf("新隔离文件内容不正确: %q", got)
	}
}

// TestWALCleanupUncertainRecovers 验证 P2-1：WAL ACK 删除同步失败与写入同步失败拆分统计，
// 清理不确定在后续成功同步后恢复。
func TestWALCleanupUncertainRecovers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	w := newEventWAL(dir)
	ev1 := model.BehaviorEvent{EventID: "cl-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	if err := w.Write(ev1); err != nil {
		t.Fatal(err)
	}
	orig := syncDirFn
	syncDirFn = func(d string) error { return errors.New("injected ack sync failure") }
	defer func() { syncDirFn = orig }()
	w.Ack("cl-1")
	b := w.Backlog()
	if b.AckSyncFailed != 1 || b.SyncFailed != 0 {
		t.Fatalf("ACK 删除同步失败应单独计入 ack_sync_failed，不混入写入同步失败: %+v", b)
	}
	if !b.CleanupUncertain || b.LastCleanupFailedAt.IsZero() {
		t.Fatalf("ACK 删除同步失败后清理状态应不确定: %+v", b)
	}
	// 恢复同步后再次 ACK 成功：清理状态恢复，累计失败保留。
	syncDirFn = orig
	ev2 := model.BehaviorEvent{EventID: "cl-2", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	if err := w.Write(ev2); err != nil {
		t.Fatal(err)
	}
	w.Ack("cl-2")
	b = w.Backlog()
	if b.CleanupUncertain {
		t.Fatalf("后续清理同步成功后应恢复为不确定=false: %+v", b)
	}
	if b.AckSyncFailed != 1 || b.LastCleanupSuccessAt.IsZero() {
		t.Fatalf("累计失败与最近成功时间应保留: %+v", b)
	}
}

func readQuarantineMeta(t *testing.T, path string) quarantineMeta {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取隔离元数据失败: %v", err)
	}
	var meta quarantineMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	return meta
}
