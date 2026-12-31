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

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestLoadOrInitIncidentSeqPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	inst, seq, loaded, err := loadOrInitIncidentSeq(dir)
	if err != nil {
		t.Fatalf("首次初始化序号状态失败: %v", err)
	}
	if inst == "" || seq != 0 || loaded {
		t.Fatalf("首次启动应生成新实例且序号从 0 开始: inst=%q seq=%d loaded=%v", inst, seq, loaded)
	}
	if err := saveIncidentSeq(dir, inst, 3); err != nil {
		t.Fatal(err)
	}
	inst2, seq2, loaded2, err := loadOrInitIncidentSeq(dir)
	if err != nil {
		t.Fatalf("重启加载序号状态失败: %v", err)
	}
	if inst2 != inst || seq2 != 3 || !loaded2 {
		t.Fatalf("重启后应沿用同一实例与已持久化序号: inst=%q seq=%d loaded=%v", inst2, seq2, loaded2)
	}
	// 状态文件损坏：拒绝启动（不得自动创建新实例），需人工核对处理。
	if err := os.WriteFile(incidentSeqPath(dir), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if inst3, seq3, loaded3, err := loadOrInitIncidentSeq(dir); err == nil {
		t.Fatalf("状态文件损坏时必须返回错误拒绝启动: inst=%q seq=%d loaded=%v", inst3, seq3, loaded3)
	}
}

func TestLoadOrInitIncidentSeqRejectsInvalidAndUnreadableState(t *testing.T) {
	// 缺少实例 ID 视为损坏，拒绝启动。
	dir := t.TempDir()
	if err := os.WriteFile(incidentSeqPath(dir), []byte(`{"next_seq":5}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadOrInitIncidentSeq(dir); err == nil {
		t.Fatal("缺少实例 ID 的序号状态文件必须拒绝启动")
	}
	// 读取路径被目录占用（模拟读取错误，非 ErrNotExist）：不得误判为首次启动并生成新实例。
	dir2 := t.TempDir()
	if err := os.Mkdir(incidentSeqPath(dir2), 0o700); err != nil {
		t.Fatal(err)
	}
	if inst, _, _, err := loadOrInitIncidentSeq(dir2); err == nil {
		t.Fatalf("读取序号状态失败时必须拒绝启动而非新建实例: inst=%q", inst)
	}
}

func TestIncidentSpoolInterleavedWithLiveReportKeepsInstanceAndSequence(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	spoolDir := filepath.Join(dir, "spool")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(spoolDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []model.IncidentReport
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/incident" {
			http.NotFound(w, r)
			return
		}
		var ir model.IncidentReport
		if err := json.NewDecoder(r.Body).Decode(&ir); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		got = append(got, ir)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true,"ack":"durable"}`))
	}))
	defer srv.Close()
	opt := Options{Server: srv.URL, Token: "tok", Timeout: 5 * time.Second, SpoolDir: spoolDir, StateDir: stateDir}

	// 模拟重启后恢复同一实例与序号。
	inst, nextSeq, loaded, err := loadOrInitIncidentSeq(stateDir)
	if err != nil || loaded || inst == "" {
		t.Fatalf("初始化实例失败: inst=%q loaded=%v", inst, loaded)
	}
	mkReport := func(seq uint64, id string) *model.IncidentReport {
		return &model.IncidentReport{
			AgentID: "a", SentAt: time.Now(), AgentInstanceID: inst, BatchSeq: seq,
			Nodes: []model.IntrusionNode{{IncidentID: id, AgentID: "a", State: model.StateOpen}},
		}
	}
	// 停机前遗留两个未补发批次：seq 1、2。
	for i, seq := range []uint64{1, 2} {
		if _, err := spoolIncidents(spoolDir, mkReport(seq, "spool-"+pad3(i))); err != nil {
			t.Fatal(err)
		}
	}
	// 第一轮限量补发：只发出 seq 1。
	sent, _ := drainSpoolWithAck(context.Background(), opt, 1)
	if sent != 1 {
		t.Fatalf("限量补发应只发送 1 份: got %d", sent)
	}
	// 模拟停机前已持久化到 seq 2（spool 中保存的是 seq 1、2）。
	nextSeq = 2
	if err := saveIncidentSeq(stateDir, inst, nextSeq); err != nil {
		t.Fatal(err)
	}
	// 实时上报交错：生成新批次 seq 3（持久化后发送）。
	nextSeq++
	if err := saveIncidentSeq(stateDir, inst, nextSeq); err != nil {
		t.Fatal(err)
	}
	if err := pushIncidents(context.Background(), opt, mkReport(nextSeq, "live")); err != nil {
		t.Fatalf("实时上报失败: %v", err)
	}
	// 下一轮补发剩余 seq 2。
	if sent, _ := drainSpoolWithAck(context.Background(), opt, 1); sent != 1 {
		t.Fatalf("剩余 spool 应补发 1 份: got %d", sent)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 3 {
		t.Fatalf("服务端应收到 3 份上报: %d", len(got))
	}
	seen := map[uint64]bool{}
	for _, r := range got {
		if r.AgentInstanceID != inst {
			t.Fatalf("重启前后所有批次应属于同一实例 %q: got %q", inst, r.AgentInstanceID)
		}
		if r.BatchSeq == 0 || seen[r.BatchSeq] {
			t.Fatalf("批次序号应唯一且非 0: %+v", r.BatchSeq)
		}
		seen[r.BatchSeq] = true
	}
	if !seen[1] || !seen[2] || !seen[3] {
		t.Fatalf("应收到批次 1、2、3: %v", seen)
	}
	inst2, seq2, loaded2, err := loadOrInitIncidentSeq(stateDir)
	if err != nil {
		t.Fatalf("重启加载序号状态失败: %v", err)
	}
	if inst2 != inst || seq2 != 3 || !loaded2 {
		t.Fatalf("重启后应恢复同一实例与序号 3: inst=%q seq=%d loaded=%v", inst2, seq2, loaded2)
	}
}

func TestSaveIncidentSeqDirSyncFailureReturnsError(t *testing.T) {
	dir := t.TempDir()
	orig := syncDirFn
	syncDirFn = func(string) error { return errors.New("injected state dir sync failure") }
	defer func() { syncDirFn = orig }()
	if err := saveIncidentSeq(dir, "inst-sync", 1); err == nil {
		t.Fatal("父目录 fsync 失败时 saveIncidentSeq 必须返回错误")
	}
	// 恢复目录同步后应能正常持久化。
	syncDirFn = orig
	if err := saveIncidentSeq(dir, "inst-sync", 2); err != nil {
		t.Fatalf("恢复后持久化失败: %v", err)
	}
	inst, seq, loaded, err := loadOrInitIncidentSeq(dir)
	if err != nil || !loaded || inst != "inst-sync" || seq != 2 {
		t.Fatalf("恢复后状态不正确: inst=%q seq=%d loaded=%v err=%v", inst, seq, loaded, err)
	}
}

func TestLoadOrInitIncidentSeqReturnsInitPersistError(t *testing.T) {
	dir := t.TempDir()
	orig := syncDirFn
	syncDirFn = func(string) error { return errors.New("injected init sync failure") }
	defer func() { syncDirFn = orig }()
	if inst, seq, loaded, err := loadOrInitIncidentSeq(dir); err == nil {
		t.Fatalf("初始化持久化失败必须返回错误: inst=%q seq=%d loaded=%v", inst, seq, loaded)
	}
}

func TestPrepareIncidentSeqFailureDoesNotAdvanceAndRecovers(t *testing.T) {
	dir := t.TempDir()
	orig := syncDirFn
	syncDirFn = func(string) error { return errors.New("injected state dir sync failure") }
	defer func() { syncDirFn = orig }()
	next, err := prepareIncidentSeq(dir, "inst-prep", 4)
	if err == nil {
		t.Fatal("持久化失败时 prepareIncidentSeq 必须返回错误")
	}
	if next != 4 {
		t.Fatalf("持久化失败不得推进序号: got %d want 4", next)
	}
	syncDirFn = orig
	next, err = prepareIncidentSeq(dir, "inst-prep", 4)
	if err != nil || next != 5 {
		t.Fatalf("恢复后应推进到 5: next=%d err=%v", next, err)
	}
	inst, seq, loaded, lerr := loadOrInitIncidentSeq(dir)
	if lerr != nil || !loaded || inst != "inst-prep" || seq != 5 {
		t.Fatalf("恢复后状态不正确: inst=%q seq=%d loaded=%v err=%v", inst, seq, loaded, lerr)
	}
}

func TestPrepareIncidentSeqMaxUint64Rejected(t *testing.T) {
	dir := t.TempDir()
	next, err := prepareIncidentSeq(dir, "inst-max", ^uint64(0))
	if err == nil || next != ^uint64(0) {
		t.Fatalf("达到 uint64 上限时不得回绕: next=%d err=%v", next, err)
	}
}

func TestBuildAgentHealthReportsSequencePersistenceFailure(t *testing.T) {
	now := time.Now()
	ah := buildAgentHealth(now, Options{SpoolDir: t.TempDir()}, nil, nil, behavior.ProcScanResult{}, nil, incidentSeqStatus{
		InstanceID:         "inst-x",
		LastSeq:            7,
		PersistFailed:      true,
		PersistFailedTotal: 2,
		LastError:          "injected error",
	}, nil)
	if ah.IncidentSeqState != "sequence_persistence_failed" || ah.IncidentSeqInstanceID != "inst-x" ||
		ah.IncidentSeqLast != 7 || ah.IncidentSeqPersistFailed != 2 || ah.IncidentSeqLastError != "injected error" {
		t.Fatalf("健康上报应体现序号持久化失败: %+v", ah)
	}
	ok := buildAgentHealth(now, Options{SpoolDir: t.TempDir()}, nil, nil, behavior.ProcScanResult{}, nil, incidentSeqStatus{
		InstanceID: "inst-x", LastSeq: 8,
	}, nil)
	if ok.IncidentSeqState != "ok" {
		t.Fatalf("恢复后健康状态应为 ok: %+v", ok)
	}
}

func TestCollectHealthDegradesWhenSequencePersistenceFailed(t *testing.T) {
	cs := &model.CollectStatus{
		ProcessSource: model.SourceStatus{State: "ok"},
		FileSource:    model.SourceStatus{State: "ok"},
		NetworkSource: model.SourceStatus{State: "ok"},
		AgentHealth:   &model.AgentHealth{IncidentSeqState: "sequence_persistence_failed"},
	}
	health, reasons := EvaluateCollectHealth(cs, nil, false, false)
	if health != model.HealthDegraded || cs.Confidence != model.ConfidencePersistFailed {
		t.Fatalf("序号持久化失败应降级且置信度为 persist_failed: health=%s confidence=%s", health, cs.Confidence)
	}
	found := false
	for _, r := range reasons {
		if strings.Contains(r, "sequence_persistence_failed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("降级原因应包含 sequence_persistence_failed: %v", reasons)
	}
	// 持久化恢复后应回到健康状态。
	cs.AgentHealth.IncidentSeqState = "ok"
	health, _ = EvaluateCollectHealth(cs, nil, false, false)
	if health != model.HealthHealthy || cs.Confidence != model.ConfidenceComplete {
		t.Fatalf("恢复后应回到健康状态: health=%s confidence=%s", health, cs.Confidence)
	}
}

func TestEvaluateCollectHealthBatchPersistFailureAndInstanceReset(t *testing.T) {
	cs := &model.CollectStatus{
		ProcessSource: model.SourceStatus{State: "ok"},
		FileSource:    model.SourceStatus{State: "ok"},
		NetworkSource: model.SourceStatus{State: "ok"},
		AgentHealth:   &model.AgentHealth{IncidentBatchState: "content_persist_failed"},
	}
	health, reasons := EvaluateCollectHealth(cs, nil, false, false)
	if health != model.HealthDegraded || cs.Confidence != model.ConfidencePersistFailed {
		t.Fatalf("批次内容持久化失败应降级且置信度 persist_failed: health=%s confidence=%s", health, cs.Confidence)
	}
	found := false
	for _, r := range reasons {
		if strings.Contains(r, "content_persist_failed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("降级原因应包含批次持久化失败: %v", reasons)
	}
	// uncertain 同样降级。
	cs.AgentHealth = &model.AgentHealth{IncidentBatchState: "uncertain"}
	health, _ = EvaluateCollectHealth(cs, nil, false, false)
	if health != model.HealthDegraded || cs.Confidence != model.ConfidencePersistFailed {
		t.Fatalf("批次状态不确定应降级: health=%s confidence=%s", health, cs.Confidence)
	}
	// 实例身份重置：显式告警原因（partial），不静默。
	cs.AgentHealth = &model.AgentHealth{IncidentSeqInstanceReset: true}
	health, reasons = EvaluateCollectHealth(cs, nil, false, false)
	if health != model.HealthPartial {
		t.Fatalf("实例身份重置应产生显式健康告警: health=%s", health)
	}
	found = false
	for _, r := range reasons {
		if strings.Contains(r, "incident_instance_reset") {
			found = true
		}
	}
	if !found {
		t.Fatalf("应包含 incident_instance_reset 原因: %v", reasons)
	}
}

func TestLoadOrInitIncidentSeqRejectsMissingStateWithPendingData(t *testing.T) {
	dir := t.TempDir()
	pb := testPendingBatch(3, "inst-old")
	if err := saveIncidentPendingBatch(dir, pb); err != nil {
		t.Fatal(err)
	}
	if inst, _, _, err := loadOrInitIncidentSeq(dir); err == nil {
		t.Fatalf("序号状态文件缺失但存在 Pending Batch 时不得自动创建新实例: inst=%q", inst)
	}
	// 无任何历史待确认数据时允许首次初始化。
	dir2 := t.TempDir()
	if inst, _, loaded, err := loadOrInitIncidentSeq(dir2); err != nil || inst == "" || loaded {
		t.Fatalf("首次启动应允许初始化新实例: inst=%q loaded=%v err=%v", inst, loaded, err)
	}
}

func TestDetectHistoricalIncidentData(t *testing.T) {
	dir := t.TempDir()
	spool := filepath.Join(dir, "spool")
	if err := os.MkdirAll(spool, 0o755); err != nil {
		t.Fatal(err)
	}
	// 仅普通异常 spool 不算历史入侵批次。
	if err := os.WriteFile(filepath.Join(spool, "anomaly-1.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, n, err := detectHistoricalIncidentData(dir, spool); err != nil || p || n != 0 {
		t.Fatalf("普通 spool 不应触发完整性恢复: pending=%v n=%d err=%v", p, n, err)
	}
	if err := os.WriteFile(filepath.Join(spool, "incident-inst-old-3.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, n, err := detectHistoricalIncidentData(dir, spool); err != nil || p || n != 1 {
		t.Fatalf("应检测到 Spool 历史入侵批次: pending=%v n=%d err=%v", p, n, err)
	}
	if err := os.WriteFile(incidentPendingBatchPath(dir), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, _, err := detectHistoricalIncidentData(dir, spool); err != nil || !p {
		t.Fatalf("应检测到 Pending Batch: pending=%v err=%v", p, err)
	}
}
