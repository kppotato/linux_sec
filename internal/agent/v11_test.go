package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/config"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func behaviorEvent(rule string, t time.Time, c *model.ContainerRef, cmd string) model.BehaviorEvent {
	return model.BehaviorEvent{
		EventID:   "ev-" + rule + "-" + t.Format("150405"),
		Time:      t,
		Rule:      rule,
		Kind:      "entry",
		Severity:  model.Critical,
		Score:     35,
		Title:     "服务进程派生 Shell",
		Target:    "pid=102 bash",
		Detail:    "命令行: " + cmd,
		Container: c,
		Chain: []model.ProcNode{
			{PID: 100, Comm: "nginx"},
			{PID: 102, Comm: "bash", Cmdline: cmd},
		},
	}
}

func TestTrackerBehaviorOneShotAndContainerIsolation(t *testing.T) {
	tr := NewTracker(t.TempDir())
	t0 := time.Now().Truncate(time.Second)
	c1 := &model.ContainerRef{ID: "a1", Name: "web1", Runtime: "docker", Key: "docker|web1"}
	c2 := &model.ContainerRef{ID: "b1", Name: "web2", Runtime: "docker", Key: "docker|web2"}

	rep := &model.AgentReport{Events: []model.BehaviorEvent{behaviorEvent("BEH-001", t0, c1, "bash -c id")}}
	evs, active := tr.Observe(rep, t0)
	if len(evs) != 1 || evs[0].Kind != "behavior" || evs[0].Container == nil || evs[0].Container.Name != "web1" {
		t.Fatalf("行为事件应上报并带容器归属: %+v", evs)
	}
	if active != 1 {
		t.Fatalf("活动异常应为 1，实际 %d", active)
	}

	// 同一容器同一命令，去重窗口内 → 不重复上报。
	rep2 := &model.AgentReport{Events: []model.BehaviorEvent{behaviorEvent("BEH-001", t0.Add(2*time.Minute), c1, "bash -c id")}}
	if evs, _ := tr.Observe(rep2, t0.Add(2*time.Minute)); len(evs) != 0 {
		t.Fatalf("去重窗口内相同行为不应重复上报: %+v", evs)
	}

	// 另一个容器执行相同命令 → 独立事件（指纹含容器身份）。
	rep3 := &model.AgentReport{Events: []model.BehaviorEvent{behaviorEvent("BEH-001", t0.Add(2*time.Minute), c2, "bash -c id")}}
	evs, _ = tr.Observe(rep3, t0.Add(2*time.Minute))
	if len(evs) != 1 {
		t.Fatalf("不同容器执行相同命令应各自上报: %+v", evs)
	}

	// 超过去重窗口再次发生 → 重新上报（EventID 不同）。
	rep4 := &model.AgentReport{Events: []model.BehaviorEvent{behaviorEvent("BEH-001", t0.Add(8*time.Minute), c1, "bash -c id")}}
	evs, _ = tr.Observe(rep4, t0.Add(8*time.Minute))
	if len(evs) != 1 || evs[0].Action != "open" {
		t.Fatalf("超过去重窗口应重新上报: %+v", evs)
	}

	// 行为事件不会因"连续 3 轮缺失"被自动 resolve。
	empty := &model.AgentReport{}
	var resolved int
	for i := 0; i < 5; i++ {
		es, _ := tr.Observe(empty, t0.Add(time.Duration(10+i*5)*time.Minute))
		for _, e := range es {
			if e.Action == "resolve" {
				resolved++
			}
		}
	}
	if resolved != 0 {
		t.Fatalf("行为事件不应自动 resolve，实际 %d 条", resolved)
	}
}

func TestCollectStatusOfflineAndDegraded(t *testing.T) {
	dir := t.TempDir()
	write := func(logical, content string) {
		p := filepath.Join(dir, filepath.FromSlash(logical))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("proc/1/comm", "systemd\n")
	root := fsutil.NewRoot(dir)
	opt := Options{AuditEnabled: true}

	// 离线根目录：进程源 ok，文件/网络/audit 为 disabled，不判降级。
	cs := buildCollectStatus(root, nil, opt, time.Now())
	if cs.ProcessSource.State != "ok" {
		t.Fatalf("进程源应为 ok: %+v", cs.ProcessSource)
	}
	if cs.FileSource.State != "disabled" || cs.NetworkSource.State != "disabled" {
		t.Fatalf("离线模式文件/网络源应为 disabled: %+v", cs)
	}
	if cs.DegradedNow() {
		t.Fatalf("离线根目录模式不应判为降级")
	}

	// 进程源不可用（/proc 缺失）→ 降级。
	empty := fsutil.NewRoot(t.TempDir())
	cs = buildCollectStatus(empty, nil, opt, time.Now())
	if cs.ProcessSource.State != "unavailable" || !cs.DegradedNow() {
		t.Fatalf("/proc 缺失应判降级: %+v", cs)
	}

	// 配置解析：behavior 段。
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("dedup_window_min: 3\nquiet_after_min: 20\nincident_window_sec: 90\naudit_log: /tmp/a.log\nproc_state_enabled: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Behavior.DedupWindowMin != 3 || cfg.Behavior.QuietAfterMin != 20 || cfg.Behavior.IncidentWindowSec != 90 || cfg.Behavior.AuditLog != "/tmp/a.log" || cfg.Behavior.ProcStateEnabled {
		t.Fatalf("behavior 配置解析错误: %+v", cfg.Behavior)
	}
}

func TestDrainSpoolIncidents(t *testing.T) {
	var paths []string
	var got model.IncidentReport
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/api/v1/agent/incident" {
			_ = json.NewDecoder(r.Body).Decode(&got)
		}
		_, _ = w.Write([]byte(`{"ok":true,"ack":"durable"}`))
	}))
	defer srv.Close()

	spoolDir := t.TempDir()
	ir := &model.IncidentReport{
		AgentID: "web-01",
		SentAt:  time.Now(),
		Nodes: []model.IntrusionNode{{
			IncidentID: "inc-abc", AgentID: "web-01", State: model.StateOpen,
			EntryRule: "BEH-001", Severity: model.Critical, Score: 35,
		}},
	}
	if _, err := spoolIncidents(spoolDir, ir); err != nil {
		t.Fatal(err)
	}
	opt := Options{Server: srv.URL, Token: "t", Timeout: 5 * time.Second, SpoolDir: spoolDir}
	if n := drainSpool(context.Background(), opt, 0); n != 1 {
		t.Fatalf("应补发 1 份入侵节点上报，实际 %d", n)
	}
	if len(paths) != 1 || paths[0] != "/api/v1/agent/incident" {
		t.Fatalf("补发路径错误: %v", paths)
	}
	if got.AgentID != "web-01" || len(got.Nodes) != 1 || got.Nodes[0].IncidentID != "inc-abc" {
		t.Fatalf("补发内容错误: %+v", got)
	}
	if entries, _ := os.ReadDir(spoolDir); len(entries) != 0 {
		t.Fatalf("补发成功后暂存应删除，剩余 %d", len(entries))
	}
}

func TestIncidentSpoolRequiresDurableAck(t *testing.T) {
	for _, tc := range []struct {
		name       string
		statusCode int
		body       string
		wantSent   int
	}{
		{name: "durable", statusCode: http.StatusOK, body: `{"ok":true,"ack":"durable"}`, wantSent: 1},
		{name: "received only", statusCode: http.StatusOK, body: `{"ok":true,"ack":"received"}`},
		{name: "missing ack", statusCode: http.StatusOK, body: `{"ok":true}`},
		{name: "server error", statusCode: http.StatusInternalServerError, body: `{"error":"disk failure"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetSpoolIndexes()
			dir := t.TempDir()
			spoolDir := filepath.Join(dir, "spool")
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.statusCode)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			ir := &model.IncidentReport{
				AgentID: "web-01",
				SentAt:  time.Now(),
				Nodes: []model.IntrusionNode{{
					IncidentID: "inc-durable-ack", AgentID: "web-01", State: model.StateOpen, Severity: model.Critical,
				}},
			}
			path, err := spoolIncidents(spoolDir, ir)
			if err != nil {
				t.Fatal(err)
			}
			opt := Options{Server: srv.URL, Token: "t", Timeout: 5 * time.Second, SpoolDir: spoolDir}
			sent, acked := drainSpoolWithAck(context.Background(), opt, 0)
			if sent != tc.wantSent {
				t.Fatalf("补发计数错误: got=%d want=%d", sent, tc.wantSent)
			}
			_, statErr := os.Stat(path)
			if tc.wantSent == 1 {
				if statErr == nil || !os.IsNotExist(statErr) {
					t.Fatalf("durable ACK 后 spool 应被删除，stat err=%v", statErr)
				}
			} else if statErr != nil {
				t.Fatalf("未收到 durable ACK 时必须保留 spool: %v", statErr)
			}
			if tc.wantSent == 0 && len(acked) != 0 {
				t.Fatalf("未收到 durable ACK 不得 ACK WAL: %v", acked)
			}
		})
	}
}
