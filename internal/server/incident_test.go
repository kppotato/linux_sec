package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func sampleIncident(id string, state string, t0 time.Time) model.IntrusionNode {
	return model.IntrusionNode{
		IncidentID:     id,
		CorrelationKey: "web-01|docker|web|nginx",
		AgentID:        "web-01",
		Hostname:       "web-prod-01",
		Container:      &model.ContainerRef{ID: "cid1", Name: "web", Runtime: "docker", Key: "docker|web"},
		State:          state,
		Severity:       model.Critical,
		Score:          65,
		EntryRule:      "BEH-001",
		EntryTitle:     "服务进程派生 Shell",
		ServiceProc:    &model.ProcRef{PID: 100, Comm: "nginx"},
		EntryProc:      &model.ProcRef{PID: 102, Comm: "bash"},
		FirstSeen:      t0,
		LastSeen:       t0,
		Count:          1,
		Signals: []model.BehaviorEvent{{
			EventID: "ev-1", Time: t0, Rule: "BEH-001", Kind: "entry",
			Severity: model.Critical, Title: "服务进程派生 Shell", Target: "pid=102 bash",
		}},
		StateReason: "发现入侵行为",
	}
}

func TestIncidentFlow(t *testing.T) {
	_, astore, srv := newTestServer(t, "secret-token")
	t0 := time.Now().Truncate(time.Second)

	node := sampleIncident("inc-1", model.StateOpen, t0)
	rep := model.IncidentReport{AgentID: "web-01", SentAt: t0, Nodes: []model.IntrusionNode{node}}

	// 无 token → 401
	resp := postJSON(t, srv.URL+"/api/v1/agent/incident", "", rep)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无 token 上报入侵节点应 401，实际 %d", resp.StatusCode)
	}
	// 带 token → 200
	resp = postJSON(t, srv.URL+"/api/v1/agent/incident", "secret-token", rep)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("上报入侵节点应 200，实际 %d", resp.StatusCode)
	}

	// 查询列表与详情
	var list struct {
		Incidents []model.IntrusionNode `json:"incidents"`
		Total     int                   `json:"total"`
	}
	getJSON(t, srv.URL+"/api/v1/incidents?agent=web-01&state=open", &list)
	if list.Total != 1 || list.Incidents[0].IncidentID != "inc-1" {
		t.Fatalf("入侵节点列表错误: %+v", list)
	}
	var got model.IntrusionNode
	getJSON(t, srv.URL+"/api/v1/incidents/inc-1?agent=web-01", &got)
	if got.IncidentID != "inc-1" || got.EntryRule != "BEH-001" || got.Container == nil || got.Container.Name != "web" {
		t.Fatalf("入侵节点详情错误: %+v", got)
	}

	// 重复投递同一 EventID → 信号不重复追加。
	resp = postJSON(t, srv.URL+"/api/v1/agent/incident", "secret-token", rep)
	resp.Body.Close()
	got = model.IntrusionNode{}
	getJSON(t, srv.URL+"/api/v1/incidents/inc-1?agent=web-01", &got)
	if len(got.Signals) != 1 {
		t.Fatalf("同一 EventID 不应重复入库，signals=%d", len(got.Signals))
	}

	// 追加新信号 + 状态 ongoing。
	upd := node
	upd.State = model.StateOngoing
	upd.Count = 2
	upd.Signals = append(upd.Signals, model.BehaviorEvent{EventID: "ev-2", Time: t0.Add(5 * time.Second), Rule: "BEH-002", Kind: "entry", Severity: model.High, Title: "服务进程派生下载工具", Target: "pid=103 curl"})
	upd.StateReason = ""
	upd.Score = 70
	resp = postJSON(t, srv.URL+"/api/v1/agent/incident", "secret-token", model.IncidentReport{AgentID: "web-01", SentAt: t0.Add(5 * time.Second), Nodes: []model.IntrusionNode{upd}})
	resp.Body.Close()
	getJSON(t, srv.URL+"/api/v1/incidents/inc-1?agent=web-01", &got)
	if got.State != model.StateOngoing || len(got.Signals) != 2 || got.Count != 2 {
		t.Fatalf("增量合并错误: state=%s signals=%d count=%d", got.State, len(got.Signals), got.Count)
	}

	// 人工关闭（仅超级管理员，操作人取认证主体，忽略请求体 by 字段）。
	closeBody := map[string]string{"by": "forged-user", "reason": "已隔离并处置"}
	b, _ := json.Marshal(closeBody)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/incidents/inc-1/close?agent=web-01", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+testSuperAdminTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("关闭应 200，实际 %d", resp.StatusCode)
	}
	getJSON(t, srv.URL+"/api/v1/incidents/inc-1?agent=web-01", &got)
	if got.State != model.StateClosed || got.ClosedBy != testSuperAdminName {
		t.Fatalf("关闭后状态错误: state=%s closed_by=%s", got.State, got.ClosedBy)
	}

	// 已关闭后收到旧状态/旧信号回退（无新 EventID）→ 保持 closed。
	stale := node
	stale.State = model.StateQuiet
	stale.Count = 2
	stale.Signals = got.Signals
	resp = postJSON(t, srv.URL+"/api/v1/agent/incident", "secret-token", model.IncidentReport{AgentID: "web-01", SentAt: t0.Add(time.Minute), Nodes: []model.IntrusionNode{stale}})
	resp.Body.Close()
	getJSON(t, srv.URL+"/api/v1/incidents/inc-1?agent=web-01", &got)
	if got.State != model.StateClosed {
		t.Fatalf("已关闭节点不应被无新信号的状态回退: %s", got.State)
	}

	// 关闭后出现新行为信号 → 重新打开 ongoing。
	reopen := node
	reopen.State = model.StateOngoing
	reopen.Count = 3
	reopen.Signals = append(got.Signals, model.BehaviorEvent{EventID: "ev-3", Time: t0.Add(2 * time.Minute), Rule: "BEH-018", Kind: "entry", Severity: model.Critical, Title: "容器逃逸行为", Target: "pid=502 nsenter"})
	resp = postJSON(t, srv.URL+"/api/v1/agent/incident", "secret-token", model.IncidentReport{AgentID: "web-01", SentAt: t0.Add(2 * time.Minute), Nodes: []model.IntrusionNode{reopen}})
	resp.Body.Close()
	getJSON(t, srv.URL+"/api/v1/incidents/inc-1?agent=web-01", &got)
	if got.State != model.StateOngoing || len(got.Signals) != 3 {
		t.Fatalf("关闭后新信号应重新打开: state=%s signals=%d", got.State, len(got.Signals))
	}

	// 主机状态同步了活动入侵数。
	h, _, ok := astore.GetHost("web-01")
	if !ok || h.ActiveIncidents != 1 {
		t.Fatalf("主机状态应同步活动入侵数: ok=%v active=%d", ok, h.ActiveIncidents)
	}

	// 持久化：入侵节点写入采用批量刷盘，重载前先 Flush（服务端退出时 Close 也会兜底刷盘）。
	if err := astore.Flush(); err != nil {
		t.Fatal(err)
	}
	astore2, err := NewAnomalyStore(astore.dir, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer astore2.Close()
	if n, ok := astore2.GetIncident("web-01", "inc-1"); !ok || n.IncidentID != "inc-1" {
		t.Fatalf("重载后应保留入侵节点: ok=%v", ok)
	}
}

func TestHeartbeatIncidentCountsAreReferencesOnly(t *testing.T) {
	_, astore, _ := newTestServer(t, "secret-token")
	now := time.Now()
	node := sampleIncident("inc-count-authority", model.StateUnknown, now)
	node.AgentID = "count-authority"
	report := model.IncidentReport{
		AgentID: "count-authority",
		SentAt:  now,
		Nodes:   []model.IntrusionNode{node},
	}
	if _, err := astore.ApplyIncidents(&report); err != nil {
		t.Fatal(err)
	}
	if err := astore.ApplyHeartbeat(&model.Heartbeat{
		AgentID: "count-authority", SentAt: now.Add(time.Second),
		ActiveIncidents: 900, UnknownIncidents: 800,
	}); err != nil {
		t.Fatal(err)
	}
	host, _, ok := astore.GetHost("count-authority")
	if !ok || host.ActiveIncidents != 1 || host.UnknownIncidents != 1 ||
		host.ReportedActiveIncidents != 900 || host.ReportedUnknownIncidents != 800 {
		t.Fatalf("心跳只能更新参考计数，服务端 Store 计数必须权威: %+v", host)
	}

	if _, ok, err := astore.CloseIncident("count-authority", "inc-count-authority", "tester", "closed"); err != nil || !ok {
		t.Fatalf("关闭入侵节点失败: ok=%v err=%v", ok, err)
	}
	if err := astore.ApplyHeartbeat(&model.Heartbeat{
		AgentID: "count-authority", SentAt: now.Add(2 * time.Second),
		ActiveIncidents: 900, UnknownIncidents: 800,
	}); err != nil {
		t.Fatal(err)
	}
	host, _, ok = astore.GetHost("count-authority")
	if !ok || host.ActiveIncidents != 0 || host.UnknownIncidents != 0 ||
		host.ReportedActiveIncidents != 900 || host.ReportedUnknownIncidents != 800 {
		t.Fatalf("心跳不得覆盖关闭后的服务端权威计数: %+v", host)
	}
}

func TestHeartbeatCollectStatus(t *testing.T) {
	_, astore, srv := newTestServer(t, "secret-token")
	hb := model.Heartbeat{
		AgentID:  "h-01",
		SentAt:   time.Now(),
		Hostname: "h-01",
		CollectStatus: &model.CollectStatus{
			ProcessSource: model.SourceStatus{State: "unavailable", Reason: "/proc 不可读"},
			FileSource:    model.SourceStatus{State: "ok"},
			Degraded:      true,
		},
	}
	// 无凭据心跳必须 401。
	resp := postJSON(t, srv.URL+"/api/v1/agent/heartbeat", "", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无凭据心跳应 401，实际 %d", resp.StatusCode)
	}
	resp = postJSON(t, srv.URL+"/api/v1/agent/heartbeat", "secret-token", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("心跳应 200，实际 %d", resp.StatusCode)
	}
	h, _, ok := astore.GetHost("h-01")
	if !ok || h.CollectStatus == nil || !h.CollectDegraded {
		t.Fatalf("心跳应保存采集状态并标记降级: %+v", h)
	}
}
