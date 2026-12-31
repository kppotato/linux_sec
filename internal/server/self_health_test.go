package server

import (
	"net/http"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestAgentHealthBeaconEndpointPersistsSelfHealth(t *testing.T) {
	_, astore, srv := newTestServer(t, "secret-token")
	now := time.Now()
	beacon := model.AgentHealthBeacon{
		AgentID:           "self-01",
		SentAt:            now,
		CollectHealth:     "partial",
		CollectConfidence: "partial",
		HealthReasons:     []string{"audit 规则被篡改"},
		Self: &model.SelfHealth{
			State:                   "upload_blocked",
			Reason:                  "主上报连续失败",
			BinaryState:             "changed",
			ConfigState:             "unchanged",
			StateDirState:           "ok",
			UploadState:             "blocked",
			DegradedModules:         []string{"audit:tampered"},
			ConsecutivePushFailures: 3,
		},
	}
	// 无凭据必须 401。
	resp := postJSON(t, srv.URL+"/api/v1/agent/health", "", beacon)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无凭据健康上报应 401，实际 %d", resp.StatusCode)
	}
	resp = postJSON(t, srv.URL+"/api/v1/agent/health", "secret-token", beacon)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("健康通道上报应 200，实际 %d", resp.StatusCode)
	}
	host, _, ok := astore.GetHost("self-01")
	if !ok || host.SelfHealth == nil {
		t.Fatalf("服务端应保存 Agent 自身安全状态: %+v", host)
	}
	if host.SelfHealth.State != "upload_blocked" || host.SelfHealth.BinaryState != "changed" ||
		len(host.SelfHealth.DegradedModules) != 1 || host.SelfHealth.ConsecutivePushFailures != 3 {
		t.Fatalf("自身健康字段未正确保存: %+v", host.SelfHealth)
	}
	if host.LastSelfHealthAt.IsZero() || host.ServerReceivedAt.IsZero() {
		t.Fatalf("应记录最后自检接收时间与服务端接收时间: %+v", host)
	}
	if host.CollectStatus == nil || host.CollectStatus.Health != "partial" {
		t.Fatalf("最小采集健康摘要应保存: %+v", host.CollectStatus)
	}
	// 缺 agent_id 时鉴权无法绑定 Agent 身份，必须拒绝。
	resp = postJSON(t, srv.URL+"/api/v1/agent/health", "secret-token", model.AgentHealthBeacon{SentAt: now})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("缺少 agent_id 应 401，实际 %d", resp.StatusCode)
	}
}
