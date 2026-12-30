package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestLoadOrInitIncidentSeqPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	inst, seq, loaded := loadOrInitIncidentSeq(dir)
	if inst == "" || seq != 0 || loaded {
		t.Fatalf("首次启动应生成新实例且序号从 0 开始: inst=%q seq=%d loaded=%v", inst, seq, loaded)
	}
	if err := saveIncidentSeq(dir, inst, 3); err != nil {
		t.Fatal(err)
	}
	inst2, seq2, loaded2 := loadOrInitIncidentSeq(dir)
	if inst2 != inst || seq2 != 3 || !loaded2 {
		t.Fatalf("重启后应沿用同一实例与已持久化序号: inst=%q seq=%d loaded=%v", inst2, seq2, loaded2)
	}
	// 状态文件损坏：生成新实例并从 0 开始，不沿用损坏内容。
	if err := os.WriteFile(incidentSeqPath(dir), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	inst3, seq3, loaded3 := loadOrInitIncidentSeq(dir)
	if inst3 == "" || inst3 == inst || seq3 != 0 || loaded3 {
		t.Fatalf("状态文件损坏时应初始化新实例: inst=%q seq=%d loaded=%v", inst3, seq3, loaded3)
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
	inst, nextSeq, loaded := loadOrInitIncidentSeq(stateDir)
	if loaded || inst == "" {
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
	inst2, seq2, loaded2 := loadOrInitIncidentSeq(stateDir)
	if inst2 != inst || seq2 != 3 || !loaded2 {
		t.Fatalf("重启后应恢复同一实例与序号 3: inst=%q seq=%d loaded=%v", inst2, seq2, loaded2)
	}
}
