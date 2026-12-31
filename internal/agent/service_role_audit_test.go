package agent

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestServiceRoleConfigAuditStateAndChangeEvent(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	changed, _, _, err := observeServiceRoleConfig(dir, "v1", "digest-a", now)
	if err != nil || changed {
		t.Fatalf("首次运行只建立基线，不产生变更事件: changed=%v err=%v", changed, err)
	}
	changed, _, _, err = observeServiceRoleConfig(dir, "v1", "digest-a", now.Add(time.Minute))
	if err != nil || changed {
		t.Fatalf("配置未变化不应重复报告变更: changed=%v err=%v", changed, err)
	}
	changed, oldVer, oldDigest, err := observeServiceRoleConfig(dir, "v2", "digest-b", now.Add(2*time.Minute))
	if err != nil || !changed || oldVer != "v1" || oldDigest != "digest-a" {
		t.Fatalf("配置变化应返回旧版本/摘要: changed=%v oldVer=%s oldDigest=%s err=%v", changed, oldVer, oldDigest, err)
	}
	ev := serviceRoleConfigChangeEvent("host-1", "v2", "digest-b", oldVer, oldDigest, now)
	if ev.Rule != "BEH-029" || ev.Source != "service-role-config" || ev.EventID == "" {
		t.Fatalf("配置变更应产生可追踪审计事件: %+v", ev)
	}
	if !strings.Contains(ev.Detail, "v1") || !strings.Contains(ev.Detail, "v2") {
		t.Fatalf("事件详情应包含新旧版本: %+v", ev.Detail)
	}
	hasDigest := false
	for _, e := range ev.Evidence {
		if e.Kind == "config_digest" && strings.Contains(e.Value, "digest-a") {
			hasDigest = true
		}
	}
	if !hasDigest {
		t.Fatalf("配置变更证据应包含摘要变化: %+v", ev.Evidence)
	}
	// 损坏的状态文件必须报错而不是静默重置基线。
	if err := os.WriteFile(serviceRoleStatePath(dir), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := observeServiceRoleConfig(dir, "v2", "digest-b", now); err == nil {
		t.Fatal("损坏的服务角色策略状态必须显式报错")
	}
}
