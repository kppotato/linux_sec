package server

import (
	"net/http"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestHeartbeatBindsAgentToMachineIDAndRejectsMismatch(t *testing.T) {
	_, astore, srv := newTestServer(t, "secret-token")
	now := time.Now()
	hb := model.Heartbeat{
		AgentID:  "bind-01",
		SentAt:   now,
		Hostname: "bind-01",
		System:   model.SystemInfo{MachineID: "mid-1"},
	}
	resp := postJSON(t, srv.URL+"/api/v1/agent/heartbeat", "secret-token", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("首次绑定心跳应成功，实际 %d", resp.StatusCode)
	}
	host, _, ok := astore.GetHost("bind-01")
	if !ok || host.MachineID != "mid-1" || host.IdentityState != "bound" {
		t.Fatalf("应绑定 machine_id: %+v", host)
	}

	// 同一 Agent 凭据换到另一台主机（machine_id 变化）必须拒绝更新。
	hb2 := hb
	hb2.SentAt = now.Add(time.Second)
	hb2.System = model.SystemInfo{MachineID: "mid-2"}
	hb2.Hostname = "evil-host"
	resp = postJSON(t, srv.URL+"/api/v1/agent/heartbeat", "secret-token", hb2)
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("machine_id 不一致必须拒绝")
	}
	host, _, _ = astore.GetHost("bind-01")
	if host.MachineID != "mid-1" || host.IdentityState != "mismatch" || host.Hostname == "evil-host" {
		t.Fatalf("不匹配时不得改写已绑定主机身份/主机名: %+v", host)
	}

	// 原主机恢复上报后重新标记 bound。
	hb.SentAt = now.Add(2 * time.Second)
	resp = postJSON(t, srv.URL+"/api/v1/agent/heartbeat", "secret-token", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("原主机上报应恢复成功，实际 %d", resp.StatusCode)
	}
	host, _, _ = astore.GetHost("bind-01")
	if host.IdentityState != "bound" {
		t.Fatalf("恢复后身份状态应为 bound: %+v", host)
	}
}

func TestReportBindsAgentInfoToMachineIDAndRejectsMismatch(t *testing.T) {
	store, _, _ := newTestServer(t, "secret-token")
	now := time.Now()
	rep := &model.AgentReport{
		ReportID: "r-1",
		AgentID:  "report-bind-01",
		SentAt:   now,
		System:   model.SystemInfo{Hostname: "h1", MachineID: "mid-r1"},
		Report:   &model.Report{},
	}
	if _, err := store.SaveReport(rep); err != nil {
		t.Fatalf("首次报告应成功: %v", err)
	}
	info, ok := store.GetAgent("report-bind-01")
	if !ok || info.MachineID != "mid-r1" {
		t.Fatalf("AgentInfo 应绑定 machine_id: %+v", info)
	}
	rep2 := &model.AgentReport{
		ReportID: "r-2",
		AgentID:  "report-bind-01",
		SentAt:   now.Add(time.Second),
		System:   model.SystemInfo{Hostname: "h2", MachineID: "mid-r2"},
		Report:   &model.Report{},
	}
	if _, err := store.SaveReport(rep2); err == nil {
		t.Fatal("报告 machine_id 不一致必须拒绝")
	}
}
