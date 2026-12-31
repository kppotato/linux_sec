package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// TestWALDirSyncFailureNotReportedAsPersisted 验证 P0：目录 fsync 失败不得向 Audit 返回持久化成功；
// 游标不得推进；恢复目录同步后重试幂等成功并重新执行目录 fsync。
func TestWALDirSyncFailureNotReportedAsPersisted(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	w := newEventWAL(dir)
	orig := syncDirFn
	syncDirFn = func(string) error { return errors.New("injected dir sync failure") }
	defer func() { syncDirFn = orig }()

	ev := model.BehaviorEvent{EventID: "sync-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	persisted, err := w.WriteBatch([]model.BehaviorEvent{ev})
	if err == nil || persisted != 0 {
		t.Fatalf("目录 fsync 失败不得返回持久化成功: persisted=%d err=%v", persisted, err)
	}
	b := w.Backlog()
	if b.WriteFailed == 0 || b.SyncFailed == 0 {
		t.Fatalf("目录 fsync 失败应计入 write_failed/sync_failed: %+v", b)
	}
	if w.LastWriteAt().IsZero() == false {
		t.Fatalf("目录 fsync 失败时不应更新 last_write_at")
	}
	// 恢复目录同步后重试：文件已 rename 存在，需重新执行目录 fsync 才返回成功。
	syncDirFn = orig
	persisted, err = w.WriteBatch([]model.BehaviorEvent{ev})
	if err != nil || persisted != 1 {
		t.Fatalf("恢复目录同步后重试应成功: persisted=%d err=%v", persisted, err)
	}
	if w.LastWriteAt().IsZero() {
		t.Fatalf("成功持久化后应记录 last_write_at")
	}
}

// TestAuditPumpWALDirSyncFailureHoldsCursor 验证目录 fsync 失败时 audit 游标不推进，恢复后重读成功。
func TestAuditPumpWALDirSyncFailureHoldsCursor(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	statePath := filepath.Join(dir, "cursor.json")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := behavior.NewPersistentAuditTailer(logPath, statePath)
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatal(err)
	}
	p := newAuditPump(nil, "host", tailer)
	p.wal = newEventWAL(filepath.Join(dir, "wal"))
	line := "type=SYSCALL msg=audit(1700000000.100:91): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=996 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"evil\" exe=\"/tmp/evil\" key=\"sentinel_exec\"\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := syncDirFn
	syncDirFn = func(string) error { return errors.New("injected dir sync failure") }
	defer func() { syncDirFn = orig }()
	p.pollOnce()
	if got := tailer.CommittedOffset(); got != 0 {
		t.Fatalf("WAL 目录 fsync 失败时游标不得推进，实际 %d", got)
	}
	if st := p.ReliabilityStats(); st.HighPersistFailed == 0 {
		t.Fatalf("目录 fsync 失败应计入高危持久化失败: %+v", st)
	}
	syncDirFn = orig
	p.pollOnce()
	if got := tailer.CommittedOffset(); got == 0 {
		t.Fatalf("目录同步恢复后应成功持久化并推进游标")
	}
	if evs := p.Drain(); len(evs) == 0 {
		t.Fatalf("恢复后高危事件应进入上报队列")
	}
}

// TestSpoolDirSyncFailureReturnsError 验证 spool 写入检查目录 fsync，失败时返回错误且不留下未确认文件。
func TestSpoolDirSyncFailureReturnsError(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	orig := syncDirFn
	syncDirFn = func(string) error { return errors.New("injected spool dir sync failure") }
	defer func() { syncDirFn = orig }()
	before := SpoolHighDropped()
	if _, err := spoolWrite(dir, "incident-", []byte(`{"event_id":"s1","severity":"high"}`), true, 0); err == nil {
		t.Fatal("spool 目录 fsync 失败应返回错误，不能声明已可靠暂存")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("目录同步失败不应留下未确认的 spool 文件: %d", len(entries))
	}
	if SpoolHighDropped() <= before {
		t.Fatalf("高危 spool 目录同步失败应计入 high_dropped")
	}
}

// TestSpoolHighRiskNeverEvicted 验证高危 spool 独立预算：满时拒绝新高危事件，绝不淘汰旧高危证据；
// 普通事件写入也不能通过淘汰高危事件腾出空间。
func TestSpoolHighRiskNeverEvicted(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	oldHigh := DefaultSpoolHighMaxBytes
	DefaultSpoolHighMaxBytes = 16 << 10
	defer func() { DefaultSpoolHighMaxBytes = oldHigh }()

	payload := []byte(`{"event_id":"h","severity":"high","data":"` + strings.Repeat("x", 6<<10) + `"}`)
	p1, err := spoolWrite(dir, "incident-", payload, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := spoolWrite(dir, "incident-", payload, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	// 第三条高危超过独立预算 → 拒绝，旧高危事件保留。
	if _, err := spoolWrite(dir, "incident-", payload, true, 0); !errors.Is(err, errSpoolFull) {
		t.Fatalf("高危 spool 满时应拒绝新事件（不得淘汰旧高危）: %v", err)
	}
	for _, p := range []string{p1, p2} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("已落盘未确认的高危 spool 文件不得被淘汰: %s %v", p, err)
		}
	}
	// 普通事件在总容量不足时只淘汰普通事件，不能淘汰高危文件。
	if _, err := spoolWrite(dir, "", payload, false, 10<<10); !errors.Is(err, errSpoolFull) {
		t.Fatalf("普通事件容量不足应拒绝且不得淘汰高危事件: %v", err)
	}
	st := spoolSnapshot(dir)
	if st.HighPending != 2 || st.HighDropped == 0 {
		t.Fatalf("高危 spool 统计不正确: %+v", st)
	}
}

// TestWALIndexInitFailureRetries 验证 P0：WAL 索引初始化失败不置 indexed，不计为空 WAL；
// 后续访问重新尝试初始化并成功。
func TestWALIndexInitFailureRetries(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	w := newEventWAL(dir)
	orig := walReadDirFn
	walReadDirFn = func(string) ([]os.DirEntry, error) {
		return nil, errors.New("injected readdir failure")
	}
	ev := model.BehaviorEvent{EventID: "idx-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	if err := w.Write(ev); err == nil {
		t.Fatal("WAL 目录不可读时写入应返回错误")
	}
	b := w.Backlog()
	if b.IndexFailed == 0 || b.IndexError == "" {
		t.Fatalf("索引初始化失败应显式统计并保留错误原因: %+v", b)
	}
	if b.Pending != 0 {
		t.Fatalf("索引失败不应报告已有事件: %+v", b)
	}
	// 恢复目录读取后再次访问：应重新尝试初始化并成功写入。
	walReadDirFn = orig
	if err := w.Write(ev); err != nil {
		t.Fatalf("目录恢复后应重新初始化索引并写入成功: %v", err)
	}
	if pending, _, _, _, _ := w.Stats(); pending != 1 {
		t.Fatalf("恢复后 WAL 应保留 1 条事件: pending=%d", pending)
	}
	if b := w.Backlog(); b.IndexError != "" {
		t.Fatalf("索引成功后应清除最近错误: %+v", b)
	}
	// 已有 WAL 文件时，索引失败恢复后应能扫描到旧事件（不能当作空 WAL）。
	dir2 := filepath.Join(t.TempDir(), "wal2")
	w2 := newEventWAL(dir2)
	if err := w2.Write(ev); err != nil {
		t.Fatal(err)
	}
	w3 := newEventWAL(dir2)
	walReadDirFn = func(string) ([]os.DirEntry, error) { return nil, errors.New("injected") }
	if got := len(w3.Pending(0, nil)); got != 0 {
		t.Fatalf("索引失败时 Pending 应为空但不得标记已索引: %d", got)
	}
	walReadDirFn = orig
	if got := len(w3.Pending(0, nil)); got != 1 {
		t.Fatalf("索引恢复后应重新扫描发现已有 WAL 事件: %d", got)
	}
}

// TestDrainSpoolAcksHighWALOnSuccess 验证高危事件责任交接：
// 暂存 spool 期间 WAL 保留；spool 补发成功后才返回事件 ID 供 ACK WAL。
func TestDrainSpoolAcksHighWALOnSuccess(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	spool := filepath.Join(dir, "spool")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/incident" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"ack":"durable"}`))
	}))
	defer srv.Close()
	opt := Options{Server: srv.URL, Token: "tok", Timeout: 5 * time.Second, SpoolDir: spool}

	w := newEventWAL(filepath.Join(dir, "wal"))
	ev := model.BehaviorEvent{EventID: "evt-inc-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	if err := w.Write(ev); err != nil {
		t.Fatal(err)
	}
	ir := &model.IncidentReport{
		AgentID: "a", SentAt: time.Now(),
		Nodes: []model.IntrusionNode{{IncidentID: "inc-1", Signals: []model.BehaviorEvent{ev}}},
	}
	if _, err := spoolIncidents(spool, ir); err != nil {
		t.Fatal(err)
	}
	// 仅写入 spool 时 WAL 仍保留（未 ACK）。
	if pending, _, _, _, _ := w.Stats(); pending != 1 {
		t.Fatalf("暂存 spool 不应删除 WAL: pending=%d", pending)
	}
	sent, acked := drainSpoolWithAck(context.Background(), opt, 0)
	if sent != 1 || len(acked) != 1 || acked[0] != "evt-inc-1" {
		t.Fatalf("补发成功应返回已送达的高危事件 ID: sent=%d acked=%v", sent, acked)
	}
	p := &auditPump{wal: w, maxHigh: 8, maxLow: 8}
	p.AckReported(acked)
	if pending, _, _, _, _ := w.Stats(); pending != 0 {
		t.Fatalf("服务端确认（spool 补发成功）后应 ACK WAL: pending=%d", pending)
	}
}

// TestSpoolIncrementalIndexAndCalibration 验证 spool 容量索引增量维护与到期校准，写入不再每次全量扫描目录。
func TestSpoolIncrementalIndexAndCalibration(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	p1, err := spoolWrite(dir, "anomaly-", []byte(`{"a":1}`), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spoolWrite(dir, "incident-", []byte(`{"event_id":"i1","severity":"high"}`), true, 0); err != nil {
		t.Fatal(err)
	}
	st := spoolSnapshot(dir)
	if st.Pending != 2 || st.HighPending != 1 || st.NormalPending != 1 || st.HighBytes <= 0 || st.NormalBytes <= 0 {
		t.Fatalf("spool 增量索引统计不正确: %+v", st)
	}
	spoolDelete(dir, p1)
	st = spoolSnapshot(dir)
	if st.Pending != 1 || st.HighPending != 1 || st.NormalBytes != 0 {
		t.Fatalf("删除后索引应增量更新: %+v", st)
	}
	// 外部新增文件：索引到期校准后应重新发现。
	if err := os.WriteFile(filepath.Join(dir, "anomaly-external.json"), []byte(`{"a":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	idx := spoolIndexFor(dir)
	idx.mu.Lock()
	idx.lastCalib = time.Now().Add(-2 * spoolCalibrateInterval)
	idx.mu.Unlock()
	st = spoolSnapshot(dir)
	if st.Pending != 2 || st.NormalPending != 1 {
		t.Fatalf("到期校准应发现外部新增文件: %+v", st)
	}
}

// TestBuildAgentHealthAndConfidence 验证 Agent 自身健康状态与检测可信度等级。
func TestBuildAgentHealthAndConfidence(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	spool := filepath.Join(dir, "spool")
	logPath := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := behavior.NewPersistentAuditTailer(logPath, filepath.Join(state, "cursor.json"))
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatal(err)
	}
	w := newEventWAL(filepath.Join(state, "wal"))
	ev := model.BehaviorEvent{EventID: "health-1", Rule: "BEH-001", Severity: model.Critical, Time: time.Now()}
	if err := w.Write(ev); err != nil {
		t.Fatal(err)
	}
	p := newAuditPump(nil, "host", tailer)
	p.wal = w
	p.mu.Lock()
	p.lastReadAt = time.Now()
	p.mu.Unlock()
	if _, err := spoolWrite(spool, "incident-", []byte(`{"event_id":"h1","severity":"high"}`), true, 0); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	procRes := behavior.ProcScanResult{
		LastSnapshotAt: now, SnapshotComplete: true,
		LastMapsCheck: now, LastFDCheck: now,
	}
	ah := buildAgentHealth(now, Options{SpoolDir: spool}, tailer, p, procRes, nil, incidentSeqStatus{}, nil)
	if ah.AuditLastReadAt.IsZero() || ah.WALLastWriteAt.IsZero() || ah.WALPending != 1 ||
		ah.SpoolPending != 1 || ah.SpoolHighPending != 1 || ah.LastProcSnapshotAt.IsZero() ||
		ah.LastMapsCheckAt.IsZero() || ah.LastFDCheckAt.IsZero() {
		t.Fatalf("Agent 自身健康状态字段不完整: %+v", ah)
	}

	cs := &model.CollectStatus{
		ProcessSource: model.SourceStatus{State: "ok"},
		FileSource:    model.SourceStatus{State: "ok"},
		NetworkSource: model.SourceStatus{State: "ok"},
		AuditSource:   model.SourceStatus{State: "ok"},
	}
	// 预算截断 → budget_skipped
	perf := &model.PerfStatus{Mode: string(ModeNormal)}
	if _, _ = EvaluateCollectHealth(cs, perf, true, false); cs.Confidence != model.ConfidenceBudgetSkipped {
		t.Fatalf("预算截断应标记 budget_skipped: %s", cs.Confidence)
	}
	// 事件持久化失败 → persist_failed
	cs2 := *cs
	cs2.Confidence = ""
	perf2 := &model.PerfStatus{Mode: string(ModeNormal), WALPersistFailed: 1}
	if _, _ = EvaluateCollectHealth(&cs2, perf2, false, false); cs2.Confidence != model.ConfidencePersistFailed {
		t.Fatalf("持久化失败应标记 persist_failed: %s", cs2.Confidence)
	}
	// 数据源不可用 → source_unavailable
	cs3 := *cs
	cs3.ProcessSource = model.SourceStatus{State: "unavailable"}
	if _, _ = EvaluateCollectHealth(&cs3, perf, false, false); cs3.Confidence != model.ConfidenceSourceUnavailable {
		t.Fatalf("数据源不可用应标记 source_unavailable: %s", cs3.Confidence)
	}
	// 全部正常 → complete
	cs4 := *cs
	if _, _ = EvaluateCollectHealth(&cs4, perf, false, false); cs4.Confidence != model.ConfidenceComplete {
		t.Fatalf("正常采集应标记 complete: %s", cs4.Confidence)
	}
}

// TestDrainSpoolAcksAnomalySourceEventID 验证异常报告暂存补发成功后返回原始行为事件 ID（用于 ACK WAL）。
func TestDrainSpoolAcksAnomalySourceEventID(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	spool := filepath.Join(dir, "spool")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/anomaly" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"ack":"durable"}`))
	}))
	defer srv.Close()
	opt := Options{Server: srv.URL, Token: "tok", Timeout: 5 * time.Second, SpoolDir: spool}
	ar := &model.AnomalyReport{
		AgentID: "a", SentAt: time.Now(),
		Events: []model.AnomalyEvent{{
			EventID: "open-fp-1", SourceEventID: "evt-src-1", Action: "open",
			Severity: model.High, Rule: "BEH-001", Title: "t",
		}},
	}
	if _, err := spoolAnomalies(spool, ar); err != nil {
		t.Fatal(err)
	}
	sent, acked := drainSpoolWithAck(context.Background(), opt, 0)
	if sent != 1 || len(acked) != 1 || acked[0] != "evt-src-1" {
		t.Fatalf("补发异常报告成功应返回源事件 ID: sent=%d acked=%v", sent, acked)
	}
}
