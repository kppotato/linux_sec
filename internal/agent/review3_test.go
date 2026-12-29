package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// TestSpoolCorruptFileQuarantined 验证 P1-1：spool 损坏文件移入 quarantine 保留证据（不直接删除）并计数。
func TestSpoolCorruptFileQuarantined(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	path, err := spoolWrite(dir, "incident-", []byte(`{"nodes":[{"incident_id":"inc-1"}]}`), true, 0)
	if err != nil {
		t.Fatal(err)
	}
	// 篡改文件内容，模拟磁盘损坏/payload_hash 不匹配。
	if err := os.WriteFile(path, []byte("{corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeQ := SpoolQuarantined()
	// 重建索引触发一次目录校验。
	resetSpoolIndexes()
	st := spoolSnapshot(dir)
	if st.Pending != 0 {
		t.Fatalf("损坏文件不应计入待发送: %+v", st)
	}
	if SpoolQuarantined() <= beforeQ {
		t.Fatalf("损坏 spool 文件应计入 spool_quarantined_total")
	}
	qpath := filepath.Join(dir, "quarantine", filepath.Base(path))
	if _, err := os.Stat(qpath); err != nil {
		t.Fatalf("损坏 spool 文件应保留在 quarantine 目录: %v", err)
	}
	if _, err := os.Stat(qpath + ".meta.json"); err != nil {
		t.Fatalf("隔离文件应带 meta 记录: %v", err)
	}
	metaRaw, _ := os.ReadFile(qpath + ".meta.json")
	var meta quarantineMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Source != "spool" || meta.File != filepath.Base(path) || meta.Size == 0 || meta.Reason == "" || meta.DiscoveredAt.IsZero() {
		t.Fatalf("隔离元数据不完整: %+v", meta)
	}
	// 健康告警：高危 spool 损坏进入 health_reasons。
	cs := &model.CollectStatus{
		ProcessSource: model.SourceStatus{State: "ok"},
		FileSource:    model.SourceStatus{State: "ok"},
		NetworkSource: model.SourceStatus{State: "ok"},
		AuditSource:   model.SourceStatus{State: "ok"},
	}
	perf := &model.PerfStatus{Mode: string(ModeNormal), SpoolQuarantined: 1}
	health, reasons := EvaluateCollectHealth(cs, perf, false, false)
	if health != model.HealthPartial || !strings.Contains(strings.Join(reasons, "；"), "quarantine") {
		t.Fatalf("spool 隔离应进入健康告警: health=%s reasons=%v", health, reasons)
	}
	if cs.Confidence != model.ConfidencePersistFailed {
		t.Fatalf("spool 隔离应标记 persist_failed: %s", cs.Confidence)
	}
}

// TestDrainSpoolQuarantinesUnmarshalFailure 验证 P1-2：payload hash 通过但 JSON 结构不兼容时隔离文件，避免永久积压。
func TestDrainSpoolQuarantinesUnmarshalFailure(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	spool := filepath.Join(dir, "spool")
	// 合法 envelope + 合法 JSON，但 nodes 类型不符合 IncidentReport。
	path, err := spoolWriteMeta(spool, "incident-", spoolMetadata{
		EventID: "bad-1", Severity: "high", EventType: "incident",
	}, []byte(`{"nodes":"not-an-array"}`), true, 0)
	if err != nil {
		t.Fatal(err)
	}
	opt := Options{SpoolDir: spool, Server: "http://127.0.0.1:1", Timeout: 200 * time.Millisecond}
	beforeQ := SpoolQuarantined()
	sent, acked := drainSpoolWithAck(context.Background(), opt, 0)
	if sent != 0 || len(acked) != 0 {
		t.Fatalf("解析失败不应视为补发成功: sent=%d acked=%v", sent, acked)
	}
	if SpoolQuarantined() != beforeQ+1 {
		t.Fatalf("JSON 解析失败应隔离 1 个文件，实际 %d", SpoolQuarantined()-beforeQ)
	}
	qpath := filepath.Join(spool, "quarantine", filepath.Base(path))
	if _, err := os.Stat(qpath); err != nil {
		t.Fatalf("解析失败文件应移入 quarantine: %v", err)
	}
	// 再次补发不应重复隔离（文件已移出活跃目录）。
	drainSpoolWithAck(context.Background(), opt, 0)
	if SpoolQuarantined() != beforeQ+1 {
		t.Fatalf("已隔离文件不应被重复处理: %d", SpoolQuarantined()-beforeQ)
	}
}

// TestWALQuarantinePersistsMetaAndSyncs 验证 P1-3：隔离操作执行原目录/quarantine 目录/meta 的 fsync，
// 元数据完整；同步失败计入 quarantine_failed 并保留可恢复状态。
func TestWALQuarantinePersistsMetaAndSyncs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	corrupt := filepath.Join(dir, "wal-0000000000000000001-000001-cafebabe.json")
	if err := os.WriteFile(corrupt, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var synced []string
	orig := syncDirFn
	syncDirFn = func(d string) error {
		mu.Lock()
		synced = append(synced, d)
		mu.Unlock()
		return orig(d)
	}
	defer func() { syncDirFn = orig }()
	w := newEventWAL(dir)
	b := w.Backlog()
	if b.Quarantined != 1 || b.QuarantineFailed != 0 {
		t.Fatalf("隔离统计不正确: %+v", b)
	}
	qdir := filepath.Join(dir, "quarantine")
	mu.Lock()
	got := append([]string(nil), synced...)
	mu.Unlock()
	// 至少：原目录、quarantine 目录（rename 后）、meta 写入后 quarantine 目录。
	if len(got) < 3 {
		t.Fatalf("隔离流程应执行原目录/quarantine 目录/meta 目录 fsync，实际调用 %v", got)
	}
	countDir := func(d string) int {
		n := 0
		for _, x := range got {
			if filepath.Clean(x) == filepath.Clean(d) {
				n++
			}
		}
		return n
	}
	if countDir(dir) < 1 || countDir(qdir) < 2 {
		t.Fatalf("fsync 目标不正确: %v", got)
	}
	qfile := filepath.Join(qdir, filepath.Base(corrupt))
	raw, err := os.ReadFile(qfile + ".meta.json")
	if err != nil {
		t.Fatalf("隔离元数据应已落盘: %v", err)
	}
	var meta quarantineMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Source != "wal" || meta.File != filepath.Base(corrupt) || meta.Size != int64(len("{broken")) || meta.Reason == "" || meta.DiscoveredAt.IsZero() {
		t.Fatalf("WAL 隔离元数据不完整: %+v", meta)
	}
	if meta.SHA256 != sha256Hex([]byte("{broken")) {
		t.Fatalf("隔离元数据应包含原始文件 SHA256: got=%s", meta.SHA256)
	}

	// 故障注入：目录 fsync 失败时隔离计数失败并保留文件（不删除证据）。
	dir2 := filepath.Join(t.TempDir(), "wal2")
	if err := os.MkdirAll(dir2, 0o755); err != nil {
		t.Fatal(err)
	}
	corrupt2 := filepath.Join(dir2, "wal-0000000000000000002-000001-deadbeef.json")
	if err := os.WriteFile(corrupt2, []byte("{broken2"), 0o600); err != nil {
		t.Fatal(err)
	}
	syncDirFn = func(string) error { return errors.New("injected sync failure") }
	w2 := newEventWAL(dir2)
	b2 := w2.Backlog()
	if b2.QuarantineFailed == 0 {
		t.Fatalf("隔离目录同步失败应计入 quarantine_failed: %+v", b2)
	}
	if _, err := os.Stat(filepath.Join(dir2, "quarantine", filepath.Base(corrupt2))); err != nil {
		t.Fatalf("同步失败时隔离文件仍应保留可恢复状态: %v", err)
	}
}

// TestSpoolDeleteSyncsDirectory 验证 P1-4：补发成功后批量 fsync spool 目录；同步失败计入指标。
func TestSpoolDeleteSyncsDirectory(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	spool := filepath.Join(dir, "spool")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	opt := Options{Server: srv.URL, Token: "tok", Timeout: 5 * time.Second, SpoolDir: spool}
	ar := &model.AnomalyReport{AgentID: "a", SentAt: time.Now(), Events: []model.AnomalyEvent{{
		EventID: "open-fp-2", SourceEventID: "evt-2", Action: "open", Severity: model.High, Rule: "BEH-001", Title: "t",
	}}}
	if _, err := spoolAnomalies(spool, ar); err != nil {
		t.Fatal(err)
	}
	orig := syncDirFn
	var mu sync.Mutex
	syncs := 0
	syncDirFn = func(d string) error {
		if filepath.Clean(d) == filepath.Clean(spool) {
			mu.Lock()
			syncs++
			mu.Unlock()
		}
		return orig(d)
	}
	defer func() { syncDirFn = orig }()
	if sent, _ := drainSpoolWithAck(context.Background(), opt, 0); sent != 1 {
		t.Fatalf("补发应成功: %d", sent)
	}
	mu.Lock()
	got := syncs
	mu.Unlock()
	if got == 0 {
		t.Fatalf("spool 删除后应 fsync 目录一次")
	}
	// 同步失败场景：计入 spool_delete_sync_failed_total。
	if _, err := spoolAnomalies(spool, ar); err != nil {
		t.Fatal(err)
	}
	syncDirFn = func(d string) error {
		if filepath.Clean(d) == filepath.Clean(spool) {
			return errors.New("injected spool dir sync failure")
		}
		return orig(d)
	}
	before := SpoolDeleteSyncFailed()
	if sent, _ := drainSpoolWithAck(context.Background(), opt, 0); sent != 1 {
		t.Fatalf("补发应成功: %d", sent)
	}
	if SpoolDeleteSyncFailed() <= before {
		t.Fatalf("删除后目录同步失败应计入 spool_delete_sync_failed_total")
	}
}

// TestSpoolHighBudgetCheckedBeforeEvictingNormal 验证 P2-1：高危独立预算已满时直接拒绝，不先淘汰普通事件。
func TestSpoolHighBudgetCheckedBeforeEvictingNormal(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	oldHigh := DefaultSpoolHighMaxBytes
	DefaultSpoolHighMaxBytes = 10 << 10
	defer func() { DefaultSpoolHighMaxBytes = oldHigh }()
	highPayload := []byte(`{"event_id":"h","severity":"high","data":"` + strings.Repeat("x", 6<<10) + `"}`)
	if _, err := spoolWrite(dir, "incident-", highPayload, true, 20<<10); err != nil {
		t.Fatal(err)
	}
	normalPath, err := spoolWrite(dir, "anomaly-", []byte(`{"data":"`+strings.Repeat("n", 6<<10)+`"}`), false, 20<<10)
	if err != nil {
		t.Fatal(err)
	}
	// 新高危事件：高危独立预算已满（6KB+6KB>10KB），应直接拒绝，普通事件不能被淘汰。
	if _, err := spoolWrite(dir, "incident-", highPayload, true, 20<<10); !errors.Is(err, errSpoolFull) {
		t.Fatalf("高危预算已满应直接拒绝: %v", err)
	}
	if _, err := os.Stat(normalPath); err != nil {
		t.Fatalf("高危预算已满时不应先淘汰普通事件: %v", err)
	}
}

// TestWALLastWriteAtRestoredFromDisk 验证 P2-2A：重启后从已有 WAL 文件恢复最近写入时间。
func TestWALLastWriteAtRestoredFromDisk(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	w := newEventWAL(dir)
	ev := model.BehaviorEvent{EventID: "lw-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	if err := w.Write(ev); err != nil {
		t.Fatal(err)
	}
	w2 := newEventWAL(dir)
	if got := w2.LastWriteAt(); got.IsZero() {
		t.Fatalf("重启后应从已有 WAL 文件恢复 last_write_at")
	}
}
