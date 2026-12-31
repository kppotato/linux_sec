package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// blockQuarantineDir 用普通文件占用 quarantine 路径，使隔离目录创建失败（模拟 rename 前的隔离失败）。
func blockQuarantineDir(t *testing.T, dir string) string {
	t.Helper()
	q := filepath.Join(dir, "quarantine")
	if err := os.WriteFile(q, []byte("blocked"), 0o600); err != nil {
		t.Fatal(err)
	}
	return q
}

// TestWALQuarantineFailureKeepsIndexOnPending 验证 P1-1：Pending 中隔离失败（文件未移走）时
// 不得删除索引/容量统计，下轮继续重试隔离；隔离成功后才移除索引。
func TestWALQuarantineFailureKeepsIndexOnPending(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	w := newEventWAL(dir)
	ev := model.BehaviorEvent{EventID: "keep-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	if err := w.Write(ev); err != nil {
		t.Fatal(err)
	}
	// 运行时文件损坏。
	w.mu.Lock()
	path := w.entries["keep-1"].path
	w.mu.Unlock()
	if err := os.WriteFile(path, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocker := blockQuarantineDir(t, dir)
	// 第一次 Pending：正常读取循环发现损坏只标记 pendingQuarantine，不在本轮直接隔离。
	if got := len(w.Pending(0, nil)); got != 0 {
		t.Fatalf("损坏文件不应产出事件: %d", got)
	}
	pending, _, _, _, _ := w.Stats()
	b := w.Backlog()
	if pending != 1 || b.Bytes <= 0 || b.Quarantined != 0 {
		t.Fatalf("损坏文件应标记待隔离并保留索引与容量占用: pending=%d bytes=%d %+v", pending, b.Bytes, b)
	}
	// 第二次 Pending：独立隔离重试调度器尝试隔离，但隔离目录被阻塞 → 失败保留索引。
	_ = w.Pending(0, nil)
	pending, _, _, _, _ = w.Stats()
	b = w.Backlog()
	if pending != 1 || b.Bytes <= 0 {
		t.Fatalf("隔离失败（文件未移走）时应保留索引与容量占用: pending=%d bytes=%d", pending, b.Bytes)
	}
	if b.QuarantineFailed == 0 || b.Quarantined != 0 {
		t.Fatalf("应计入隔离失败且不计隔离成功: %+v", b)
	}
	// 解除阻塞后重试：隔离成功，索引移除、容量归零。
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if got := len(w.Pending(0, nil)); got != 0 {
		t.Fatalf("隔离后不应产出事件: %d", got)
	}
	pending, _, _, _, _ = w.Stats()
	b = w.Backlog()
	if pending != 0 || b.Bytes != 0 || b.Quarantined != 1 {
		t.Fatalf("隔离成功后应移除索引并释放容量: pending=%d bytes=%d %+v", pending, b.Bytes, b)
	}
}

// TestWALStartupQuarantineFailureKeepsEntry 验证 P1-3：启动索引扫描遇到损坏文件且隔离失败时，
// 不得静默跳过/当作不存在，应保留为待重试条目并计入容量。
func TestWALStartupQuarantineFailureKeepsEntry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	corrupt := filepath.Join(dir, "wal-0000000000000000003-000001-aaaaaaaa.json")
	if err := os.WriteFile(corrupt, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocker := blockQuarantineDir(t, dir)
	w := newEventWAL(dir)
	b := w.Backlog()
	if b.Pending != 1 || b.Bytes <= 0 {
		t.Fatalf("启动隔离失败时损坏文件应保留在索引中并计入容量: %+v", b)
	}
	if b.QuarantineFailed == 0 || b.Quarantined != 0 {
		t.Fatalf("应计入隔离失败: %+v", b)
	}
	if _, err := os.Stat(corrupt); err != nil {
		t.Fatalf("隔离失败时原文件应保留在原位置: %v", err)
	}
	// 解除阻塞后 Pending 重试隔离成功，索引移除。
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	_ = w.Pending(0, nil)
	b = w.Backlog()
	if b.Pending != 0 || b.Bytes != 0 || b.Quarantined != 1 {
		t.Fatalf("重试隔离成功后应移除索引: %+v", b)
	}
}

// TestSpoolQuarantineFailureKeepsIndex 验证 P1-2：spool 隔离失败（rename 前失败）时原文件仍在，
// 容量索引不得移除；隔离成功后才从索引移除。
func TestSpoolQuarantineFailureKeepsIndex(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	path, err := spoolWrite(dir, "incident-", []byte(`{"nodes":[]}`), true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocker := blockQuarantineDir(t, dir)
	resetSpoolIndexes()
	beforeQ := SpoolQuarantined()
	beforeF := SpoolQuarantineFailed()
	st := spoolSnapshot(dir)
	if st.Pending != 1 || st.Bytes <= 0 {
		t.Fatalf("隔离失败时原文件应保留在容量索引中: %+v", st)
	}
	if SpoolQuarantineFailed() <= beforeF || SpoolQuarantined() != beforeQ {
		t.Fatalf("应计入隔离失败且不计隔离成功: q=%d f=%d", SpoolQuarantined()-beforeQ, SpoolQuarantineFailed()-beforeF)
	}
	// 解除阻塞后到期校准重新隔离成功。
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	idx := spoolIndexFor(dir)
	idx.mu.Lock()
	idx.lastCalib = time.Now().Add(-2 * spoolCalibrateInterval)
	idx.mu.Unlock()
	st = spoolSnapshot(dir)
	if st.Pending != 0 || st.Bytes != 0 || SpoolQuarantined() != beforeQ+1 {
		t.Fatalf("重试隔离成功后应移除容量索引: %+v", st)
	}
}

// TestDeliveryCleanupUncertainIndependent 验证 P2-1：删除后目录同步失败形成独立状态
// delivery_cleanup_uncertain，不混同 persist_failed；后续同步成功即恢复，不长期停留。
func TestDeliveryCleanupUncertainIndependent(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	spool := filepath.Join(dir, "spool")
	// 模拟最近一次清理同步失败。
	spoolCleanupMu.Lock()
	spoolLastCleanupFailedAt = time.Now()
	spoolLastCleanupSuccessAt = time.Time{}
	spoolCleanupMu.Unlock()
	defer func() {
		spoolCleanupMu.Lock()
		spoolLastCleanupFailedAt = time.Time{}
		spoolLastCleanupSuccessAt = time.Time{}
		spoolCleanupMu.Unlock()
	}()
	ah := buildAgentHealth(time.Now(), Options{SpoolDir: spool}, nil, nil, behavior.ProcScanResult{}, nil, incidentSeqStatus{}, nil)
	if !ah.DeliveryCleanupUncertain || ah.LastCleanupSyncFailedAt.IsZero() {
		t.Fatalf("清理同步失败应标记 delivery_cleanup_uncertain: %+v", ah)
	}
	cs := &model.CollectStatus{
		ProcessSource: model.SourceStatus{State: "ok"},
		FileSource:    model.SourceStatus{State: "ok"},
		NetworkSource: model.SourceStatus{State: "ok"},
		AuditSource:   model.SourceStatus{State: "ok"},
	}
	perf := &model.PerfStatus{Mode: string(ModeNormal), SpoolDeleteSyncFailed: 1, DeliveryCleanupUncertain: true}
	health, _ := EvaluateCollectHealth(cs, perf, false, false)
	if health != model.HealthPartial {
		t.Fatalf("清理同步失败应降级 partial: %s", health)
	}
	if cs.Confidence == model.ConfidencePersistFailed {
		t.Fatalf("发送成功后删除同步失败不应标记 persist_failed: %v", cs.Confidence)
	}
	if cs.Confidence != model.ConfidencePartial {
		t.Fatalf("清理不确定应标记 partial: %s", cs.Confidence)
	}
	// 后续清理同步成功：当前状态恢复，不再显示不确定（累计失败次数保留）。
	spoolCleanupMu.Lock()
	spoolLastCleanupSuccessAt = time.Now().Add(time.Second)
	spoolCleanupMu.Unlock()
	ah2 := buildAgentHealth(time.Now(), Options{SpoolDir: spool}, nil, nil, behavior.ProcScanResult{}, nil, incidentSeqStatus{}, nil)
	if ah2.DeliveryCleanupUncertain {
		t.Fatalf("后续同步成功后 delivery_cleanup_uncertain 应恢复为 false: %+v", ah2)
	}
	if ah2.LastCleanupSyncSuccessAt.IsZero() {
		t.Fatalf("应记录最近一次清理同步成功时间: %+v", ah2)
	}
	perf2 := &model.PerfStatus{Mode: string(ModeNormal), SpoolDeleteSyncFailed: 1, DeliveryCleanupUncertain: false}
	cs2 := *cs
	if h, _ := EvaluateCollectHealth(&cs2, perf2, false, false); h != model.HealthHealthy {
		t.Fatalf("累计失败但当前已恢复时不应持续降级: %s", h)
	}
}

// TestQuarantineMetaHashStable 验证 P2-2：隔离元数据哈希只针对原始内容计算，隔离文件内容保持不变。
func TestQuarantineMetaHashStable(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "bad.json")
	content := []byte(`{"broken":`)
	if err := os.WriteFile(src, content, 0o600); err != nil {
		t.Fatal(err)
	}
	res := quarantineFile("spool", src, filepath.Join(dir, "quarantine"), "测试", syncDirFn)
	if !res.Moved || res.Err != nil {
		t.Fatalf("隔离应成功: %+v", res)
	}
	raw, err := os.ReadFile(res.Path + ".meta.json")
	if err != nil {
		t.Fatal(err)
	}
	var meta quarantineMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.SHA256 != sha256Hex(content) || meta.Size != int64(len(content)) || meta.Source != "spool" {
		t.Fatalf("隔离元数据哈希/大小不正确: %+v", meta)
	}
}
