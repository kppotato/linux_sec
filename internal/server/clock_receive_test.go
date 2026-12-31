package server

import (
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestHostStateSeparatesAgentSentAtAndServerReceivedAt(t *testing.T) {
	_, astore, _ := newTestServer(t, "secret-token")
	sent := time.Now().Add(-2 * time.Minute)
	hb := &model.Heartbeat{
		AgentID:  "clock-host",
		SentAt:   sent,
		Hostname: "clock-host",
		CollectStatus: &model.CollectStatus{
			ProcessSource: model.SourceStatus{State: "ok"},
			Clock:         &model.ClockStatus{State: "jump_detected", JumpDetected: true},
		},
	}
	if err := astore.ApplyHeartbeat(hb); err != nil {
		t.Fatal(err)
	}
	host, _, ok := astore.GetHost("clock-host")
	if !ok {
		t.Fatal("心跳后应存在主机状态")
	}
	if !host.LastSeen.Equal(sent) {
		t.Fatalf("LastSeen 仍应为 Agent SentAt（不混为服务端时间）: got=%v want=%v", host.LastSeen, sent)
	}
	if host.ServerReceivedAt.IsZero() || time.Since(host.ServerReceivedAt) > time.Minute {
		t.Fatalf("应记录服务端实际接收时间: %+v", host.ServerReceivedAt)
	}
	if host.ClockSkewSec < 60 {
		t.Fatalf("应记录服务端接收时间与 Agent SentAt 的时钟差: %d", host.ClockSkewSec)
	}
	if host.CollectStatus == nil || host.CollectStatus.Clock == nil || !host.CollectStatus.Clock.JumpDetected {
		t.Fatalf("时钟状态应随心跳保存: %+v", host.CollectStatus)
	}
}
