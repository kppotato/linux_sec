package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 任务书：每 Signal 字段与每 Incident 证据体积必须有上限，防止异常/恶意上报撑爆存储与页面。
func TestIncidentSanitizeCapsPayload(t *testing.T) {
	_, astore, _ := newTestServer(t, "")
	now := time.Now().Truncate(time.Second)
	node := sampleIncident("inc-big", model.StateOpen, now)
	node.EntryTitle = strings.Repeat("标", 5000) // 多字节字符，验证不截断 UTF-8
	node.Signals = nil
	for i := 0; i < 300; i++ {
		node.Signals = append(node.Signals, model.BehaviorEvent{
			EventID:  fmt.Sprintf("ev-%d", i),
			Time:     now,
			Rule:     "BEH-001",
			Kind:     "entry",
			Severity: model.Critical,
			Title:    strings.Repeat("T", 4000),
			Target:   strings.Repeat("G", 5000),
			Detail:   strings.Repeat("A", 200000),
			Advice:   strings.Repeat("D", 10000),
		})
	}
	node.Files = make([]model.FileEvent, 200)
	for i := range node.Files {
		node.Files[i] = model.FileEvent{EventID: fmt.Sprintf("f-%d", i), Time: now, Path: "/tmp/" + strings.Repeat("x", 5000), Operation: "write", Success: true, Source: "auditd"}
	}
	node.Evidence = make([]model.Evidence, 200)
	for i := range node.Evidence {
		node.Evidence[i] = model.Evidence{Kind: "cmdline", Value: strings.Repeat("E", 10000)}
	}
	rep := model.IncidentReport{AgentID: "web-01", SentAt: now, Nodes: []model.IntrusionNode{node}}
	accepted, err := astore.ApplyIncidents(&rep)
	if err != nil || accepted != 1 {
		t.Fatalf("超限上报仍应被裁剪后接受: accepted=%d err=%v", accepted, err)
	}
	got, ok := astore.GetIncident("web-01", "inc-big")
	if !ok {
		t.Fatalf("应能查询到裁剪后的节点")
	}
	if len(got.EntryTitle) > incidentMaxTitleBytes {
		t.Fatalf("EntryTitle 应截断到 %d 字节以内，实际 %d", incidentMaxTitleBytes, len(got.EntryTitle))
	}
	if !strings.HasSuffix(got.EntryTitle, "...") {
		t.Fatalf("截断应带省略标记: %q", got.EntryTitle)
	}
	if len(got.Signals) > incidentMaxSignals {
		t.Fatalf("Signals 应限制在 %d 条以内，实际 %d", incidentMaxSignals, len(got.Signals))
	}
	if len(got.Signals) == 0 || got.Signals[len(got.Signals)-1].EventID != "ev-299" {
		t.Fatalf("应优先保留最新信号: %+v", got.Signals)
	}
	for _, s := range got.Signals {
		if len(s.Detail) > incidentMaxDetailBytes || len(s.Target) > incidentMaxTargetBytes || len(s.Title) > incidentMaxTitleBytes || len(s.Advice) > incidentMaxDetailBytes {
			t.Fatalf("信号字段超限未裁剪: detail=%d target=%d title=%d advice=%d", len(s.Detail), len(s.Target), len(s.Title), len(s.Advice))
		}
	}
	if len(got.Files) > incidentMaxFiles {
		t.Fatalf("Files 应限制在 %d 条以内，实际 %d", incidentMaxFiles, len(got.Files))
	}
	for _, f := range got.Files {
		if len(f.Path) > incidentMaxCmdlineBytes {
			t.Fatalf("文件路径超限未裁剪: %d", len(f.Path))
		}
	}
	if len(got.Evidence) > incidentMaxEvidence {
		t.Fatalf("Evidence 应限制在 %d 条以内，实际 %d", incidentMaxEvidence, len(got.Evidence))
	}
	for _, e := range got.Evidence {
		if len(e.Value) > incidentMaxDetailBytes {
			t.Fatalf("证据值超限未裁剪: %d", len(e.Value))
		}
	}
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > incidentMaxNodeEvidenceSize {
		t.Fatalf("单节点证据总体积应受 %d 字节上限约束，实际 %d", incidentMaxNodeEvidenceSize, len(data))
	}
}

// 单次上报节点数超过上限时保留最新节点。
func TestIncidentMaxNodesPerReport(t *testing.T) {
	_, astore, _ := newTestServer(t, "")
	now := time.Now().Truncate(time.Second)
	var nodes []model.IntrusionNode
	for i := 0; i < incidentMaxNodesPerReport+20; i++ {
		n := sampleIncident(fmt.Sprintf("inc-%03d", i), model.StateOpen, now)
		nodes = append(nodes, n)
	}
	accepted, err := astore.ApplyIncidents(&model.IncidentReport{AgentID: "web-01", SentAt: now, Nodes: nodes})
	if err != nil || accepted != incidentMaxNodesPerReport {
		t.Fatalf("单次上报应只处理 %d 个节点: accepted=%d err=%v", incidentMaxNodesPerReport, accepted, err)
	}
	if _, ok := astore.GetIncident("web-01", "inc-000"); ok {
		t.Fatalf("超过上限的最旧节点不应入库")
	}
	if _, ok := astore.GetIncident("web-01", fmt.Sprintf("inc-%03d", incidentMaxNodesPerReport+19)); !ok {
		t.Fatalf("最新节点应保留")
	}
}

// 任务书：Incident 持久化批量化（脏标记 + 后台定时刷盘），人工关闭同步落盘，退出时兜底刷盘。
func TestIncidentStoreBatchFlushAndShutdown(t *testing.T) {
	dir := t.TempDir()
	st, err := newIncidentStoreWithInterval(dir, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	rep := &model.IncidentReport{AgentID: "web-01", SentAt: now, Nodes: []model.IntrusionNode{sampleIncident("inc-b1", model.StateOpen, now)}}
	if accepted, err := st.Apply(rep); err != nil || accepted != 1 {
		t.Fatalf("Apply 失败: accepted=%d err=%v", accepted, err)
	}
	// 不显式 Flush，等待后台刷盘把文件写出。
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(st.path("web-01")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("后台批量刷盘未在期限内落盘")
		}
		time.Sleep(10 * time.Millisecond)
	}
	st.Shutdown()
	st2, err := newIncidentStoreWithInterval(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Shutdown()
	if n, ok := st2.Get("web-01", "inc-b1"); !ok || n.IncidentID != "inc-b1" {
		t.Fatalf("重载后应保留后台刷盘的节点: ok=%v", ok)
	}
}

func TestIncidentCloseFlushesSynchronously(t *testing.T) {
	dir := t.TempDir()
	// 后台刷盘间隔设得很大，验证人工关闭不依赖后台 tick 也能立即落盘。
	st, err := newIncidentStoreWithInterval(dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Shutdown()
	now := time.Now().Truncate(time.Second)
	rep := &model.IncidentReport{AgentID: "web-01", SentAt: now, Nodes: []model.IntrusionNode{sampleIncident("inc-c1", model.StateOpen, now)}}
	if _, err := st.Apply(rep); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Close("web-01", "inc-c1", "admin", "已处置", now.Add(time.Second)); err != nil || !ok {
		t.Fatalf("关闭节点失败: ok=%v err=%v", ok, err)
	}
	st2, err := newIncidentStoreWithInterval(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Shutdown()
	n, ok := st2.Get("web-01", "inc-c1")
	if !ok || n.State != model.StateClosed || n.ClosedBy != "admin" {
		t.Fatalf("人工关闭应同步落盘: ok=%v state=%s by=%s", ok, n.State, n.ClosedBy)
	}
}

func TestIncidentCloseUncertainPersistenceRequiresRecovery(t *testing.T) {
	dir := t.TempDir()
	st, err := newIncidentStoreWithInterval(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Shutdown()
	now := time.Now().Truncate(time.Second)
	rep := &model.IncidentReport{AgentID: "web-01", SentAt: now, Nodes: []model.IntrusionNode{sampleIncident("inc-uncertain", model.StateOpen, now)}}
	if _, err := st.Apply(rep); err != nil {
		t.Fatal(err)
	}
	calls := 0
	st.writeSnapshot = func(path string, data []byte) error {
		calls++
		if calls == 1 {
			if err := atomicWritePrivate(path, data); err != nil {
				return err
			}
			return errDirSync
		}
		return errors.New("injected rollback failure")
	}
	if _, ok, err := st.Close("web-01", "inc-uncertain", "admin", "must be reconciled", now.Add(time.Second)); !errors.Is(err, errIncidentPersistenceIndeterminate) || ok {
		t.Fatalf("回滚失败必须标记持久化结果不确定: ok=%v err=%v", ok, err)
	}
	if n, ok := st.Get("web-01", "inc-uncertain"); !ok || n.State != model.StateOpen {
		t.Fatalf("不确定持久化不得提交内存状态: ok=%v state=%s", ok, n.State)
	}
	st2, err := newIncidentStoreWithInterval(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Shutdown()
	if n, ok := st2.Get("web-01", "inc-uncertain"); !ok || n.State != model.StateClosed {
		t.Fatalf("应验证磁盘操作可能已提交，需在启动时恢复核对: ok=%v state=%s", ok, n.State)
	}
}

func TestIncidentClosePersistenceFailureRollsBackMemory(t *testing.T) {
	dir := t.TempDir()
	st, err := newIncidentStoreWithInterval(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Shutdown()
	now := time.Now().Truncate(time.Second)
	rep := &model.IncidentReport{AgentID: "web-01", SentAt: now, Nodes: []model.IntrusionNode{sampleIncident("inc-persist-fail", model.StateOpen, now)}}
	if _, err := st.Apply(rep); err != nil {
		t.Fatal(err)
	}
	st.writeSnapshot = func(string, []byte) error { return errors.New("injected persistent storage failure") }
	if _, ok, err := st.Close("web-01", "inc-persist-fail", "admin", "must not commit", now.Add(time.Second)); err == nil || ok {
		t.Fatalf("关闭持久化失败必须明确返回且不成功: ok=%v err=%v", ok, err)
	}
	if n, ok := st.Get("web-01", "inc-persist-fail"); !ok || n.State != model.StateOpen {
		t.Fatalf("关闭持久化失败后内存状态必须回滚: ok=%v state=%s", ok, n.State)
	}
	st2, err := newIncidentStoreWithInterval(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Shutdown()
	if n, ok := st2.Get("web-01", "inc-persist-fail"); !ok || n.State != model.StateOpen {
		t.Fatalf("关闭持久化失败后磁盘状态必须保持原样: ok=%v state=%s", ok, n.State)
	}
}

func TestClosedIncidentReopensWhenCountIncreasesWithoutNewEventID(t *testing.T) {
	st, err := newIncidentStoreWithInterval(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Shutdown()

	now := time.Now().Truncate(time.Second)
	initial := sampleIncident("inc-reopen-count", model.StateOngoing, now)
	report := &model.IncidentReport{AgentID: "web-01", SentAt: now, Nodes: []model.IntrusionNode{initial}}
	if _, err := st.Apply(report); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Close("web-01", initial.IncidentID, "admin", "已处置", now.Add(time.Second)); err != nil || !ok {
		t.Fatalf("关闭节点失败: ok=%v err=%v", ok, err)
	}

	updated := initial
	updated.Count++
	updated.State = model.StateOngoing
	updated.LastSeen = now.Add(2 * time.Second)
	if _, err := st.Apply(&model.IncidentReport{AgentID: "web-01", SentAt: updated.LastSeen, Nodes: []model.IntrusionNode{updated}}); err != nil {
		t.Fatal(err)
	}
	got, ok := st.Get("web-01", initial.IncidentID)
	if !ok || got.State != model.StateOngoing || got.Count != initial.Count+1 || got.ClosedBy != "" || !got.ClosedAt.IsZero() {
		t.Fatalf("Count 增长即使没有新 EventID 也应重新打开并清除关闭信息: ok=%v state=%s count=%d closed_by=%q closed_at=%v", ok, got.State, got.Count, got.ClosedBy, got.ClosedAt)
	}
	if len(got.Signals) != len(initial.Signals) || got.Signals[0].EventID != initial.Signals[0].EventID {
		t.Fatalf("测试上报必须复用原 EventID，不应依赖新信号: got=%+v", got.Signals)
	}
}

func TestShutdownRetriesFinalFlushAfterFailure(t *testing.T) {
	dir := t.TempDir()
	inc, err := newIncidentStoreWithInterval(dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	astore := &AnomalyStore{inc: inc}
	now := time.Now().Truncate(time.Second)
	report := &model.IncidentReport{AgentID: "web-01", SentAt: now, Nodes: []model.IntrusionNode{sampleIncident("inc-shutdown-fail", model.StateOpen, now)}}
	if _, err := inc.Apply(report); err != nil {
		t.Fatal(err)
	}
	persistErr := errors.New("injected shutdown flush failure")
	inc.writeSnapshot = func(string, []byte) error { return persistErr }

	var stderr bytes.Buffer
	if code := closeAnomalyStoreOnExit(astore, 0, &stderr); code != 1 {
		t.Fatalf("最终刷盘失败时正常退出码必须改为非零: %d", code)
	}
	if !strings.Contains(stderr.String(), "最终刷盘失败") || !strings.Contains(stderr.String(), persistErr.Error()) {
		t.Fatalf("服务退出必须报告刷盘失败: %s", stderr.String())
	}
	inc.mu.RLock()
	stillDirty := inc.dirty["web-01"]
	inc.mu.RUnlock()
	if !stillDirty {
		t.Fatal("最终刷盘失败的入侵数据必须保留脏状态供诊断/重试")
	}

	inc.writeSnapshot = atomicWritePrivate
	if err := inc.Shutdown(); err != nil {
		t.Fatalf("恢复存储后重复 Shutdown 应重新尝试并成功刷盘: %v", err)
	}
	if _, err := os.Stat(inc.path("web-01")); err != nil {
		t.Fatalf("重试成功后快照应存在: %v", err)
	}
	inc.mu.RLock()
	stillDirty = inc.dirty["web-01"]
	inc.mu.RUnlock()
	if stillDirty {
		t.Fatal("重试成功后脏标记应清除")
	}
}

func TestIncidentSanitizePreservesIdentityFields(t *testing.T) {
	_, astore, _ := newTestServer(t, "")
	now := time.Now().Truncate(time.Second)
	node := sampleIncident("inc-identity", model.StateOpen, now)
	node.CorrelationConfidence = strings.Repeat("x", 100)
	node.Files = []model.FileEvent{{EventID: "f-1", Time: now, Path: "/etc/cron.d/x", Operation: "create", Dev: 2053, Inode: 1234, Source: "auditd"}}
	node.Chain = []model.ProcNode{{PID: 100, Comm: "nginx", StartTime: 111}, {PID: 101, Comm: "sh", StartTime: 222}}
	rep := model.IncidentReport{AgentID: "web-01", SentAt: now, Nodes: []model.IntrusionNode{node}}
	accepted, err := astore.ApplyIncidents(&rep)
	if err != nil || accepted != 1 {
		t.Fatalf("带身份字段的上报应被接受: accepted=%d err=%v", accepted, err)
	}
	got, ok := astore.GetIncident("web-01", "inc-identity")
	if !ok {
		t.Fatal("应能查询到上报节点")
	}
	if len(got.CorrelationConfidence) > 32 {
		t.Fatalf("关联置信度应被截断: %d", len(got.CorrelationConfidence))
	}
	if len(got.Files) != 1 || got.Files[0].Dev != 2053 || got.Files[0].Inode != 1234 {
		t.Fatalf("文件 dev/inode 身份应保留: %+v", got.Files)
	}
	if len(got.Chain) != 2 || got.Chain[1].StartTime != 222 {
		t.Fatalf("进程链 StartTime 应保留: %+v", got.Chain)
	}
}
