package behavior

import (
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/config"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func testServiceRoleConfig(now time.Time, scope string) config.ServiceRoleConfig {
	return config.ServiceRoleConfig{
		Name:               "nginx",
		ProcessNames:       []string{"nginx"},
		ExecPaths:          []string{"/usr/sbin/nginx"},
		ContainerScope:     scope,
		AllowedChildren:    []string{"php-fpm"},
		AllowedCmdPatterns: []string{"nginx -s reload"},
		AllowedNetwork:     []string{"outbound:tcp:10.0.0.0/8:443"},
		AllowedWriteDirs:   []string{"/var/log/nginx"},
		AllowedLibDirs:     []string{"/usr/lib/nginx/modules"},
		ExceptionOwner:     "ops-team",
		ExceptionReason:    "发布窗口",
		ExceptionCreatedAt: now.Add(-time.Hour).Format(time.RFC3339),
		ExceptionExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
		Version:            "r1",
	}
}

func TestServicePolicyDefaultObserveOnlyNeverAutoWhitelists(t *testing.T) {
	now := time.Now()
	var nilPolicy *ServicePolicy
	ev := model.BehaviorEvent{
		Rule: "BEH-030", Severity: model.High, Score: 70, Comm: "nginx",
		Target: "/etc/passwd (open_write)", Detail: "进程 nginx 写入 /etc/passwd",
		Files: []model.FileEvent{{Path: "/etc/passwd", Comm: "nginx", Exe: "/usr/sbin/nginx"}},
	}
	if got := nilPolicy.Apply([]model.BehaviorEvent{ev}, now); got != 0 {
		t.Fatalf("未配置策略时不得命中例外: %d", got)
	}
	empty := NewServicePolicy(nil)
	events := []model.BehaviorEvent{ev}
	if got := empty.Apply(events, now); got != 0 || events[0].Severity != model.High || events[0].Score != 70 {
		t.Fatalf("默认只观察，不得自动降级或加白: got=%d ev=%+v", got, events[0])
	}
}

func TestServicePolicyPreciseFileExceptionDowngradesButKeepsAudit(t *testing.T) {
	now := time.Now()
	p := NewServicePolicy([]config.ServiceRoleConfig{testServiceRoleConfig(now, "")})
	ev := model.BehaviorEvent{
		Rule: "BEH-030", Severity: model.High, Score: 70, Comm: "nginx",
		Target: "/var/log/nginx/access.log (open_write)",
		Detail: "进程 nginx 对 /var/log/nginx/access.log 执行 open_write（成功）",
		Files:  []model.FileEvent{{Path: "/var/log/nginx/access.log", Comm: "nginx", Exe: "/usr/sbin/nginx"}},
	}
	events := []model.BehaviorEvent{ev}
	if got := p.Apply(events, now); got != 1 {
		t.Fatalf("精确命中例外应降级: got=%d", got)
	}
	if events[0].Severity != model.Medium || events[0].Score != 50 {
		t.Fatalf("命中例外应降一级并扣 20 分: %+v", events[0])
	}
	if len(events) != 1 || events[0].Rule != "BEH-030" {
		t.Fatalf("命中例外不得删除事件: %+v", events)
	}
	found := false
	for _, e := range events[0].Evidence {
		if e.Kind == "service_role_exception" && strings.Contains(e.Value, "ops-team") && strings.Contains(e.Value, "观察模式") {
			found = true
		}
	}
	if !found {
		t.Fatalf("降级事件必须保留例外所有者与观察模式证据: %+v", events[0].Evidence)
	}
	// 范围外路径不得降级。
	outside := model.BehaviorEvent{
		Rule: "BEH-030", Severity: model.High, Score: 70, Comm: "nginx",
		Target: "/etc/passwd (open_write)",
		Files:  []model.FileEvent{{Path: "/etc/passwd", Comm: "nginx", Exe: "/usr/sbin/nginx"}},
	}
	if got := p.Apply([]model.BehaviorEvent{outside}, now); got != 0 {
		t.Fatal("范围外路径不得命中例外")
	}
	// 执行路径不一致不得降级。
	wrongExe := model.BehaviorEvent{
		Rule: "BEH-030", Severity: model.High, Score: 70, Comm: "nginx",
		Target: "/var/log/nginx/access.log (open_write)",
		Files:  []model.FileEvent{{Path: "/var/log/nginx/access.log", Comm: "nginx", Exe: "/tmp/nginx"}},
	}
	if got := p.Apply([]model.BehaviorEvent{wrongExe}, now); got != 0 {
		t.Fatal("exec_paths 不一致不得命中例外")
	}
}

func TestServicePolicyExpiredContainerAndHighValueGuards(t *testing.T) {
	now := time.Now()
	cfg := testServiceRoleConfig(now, "docker|prod|nginx")
	cfg.ExceptionCreatedAt = now.Add(-48 * time.Hour).Format(time.RFC3339)
	cfg.ExceptionExpiresAt = now.Add(-24 * time.Hour).Format(time.RFC3339)
	// 构造校验可通过但已过期的角色：直接构造 ServicePolicy 绕过构造期校验以验证运行期过期判断。
	p := &ServicePolicy{roles: []config.ServiceRoleConfig{cfg}}
	active, expired := p.Status(now)
	if active != 0 || expired != 1 {
		t.Fatalf("过期例外必须计入 expired 且不生效: active=%d expired=%d", active, expired)
	}
	ev := model.BehaviorEvent{
		Rule: "BEH-030", Severity: model.High, Score: 70, Comm: "nginx",
		Target: "/var/log/nginx/access.log (open_write)",
		Files:  []model.FileEvent{{Path: "/var/log/nginx/access.log", Comm: "nginx", Exe: "/usr/sbin/nginx"}},
	}
	if got := p.Apply([]model.BehaviorEvent{ev}, now); got != 0 {
		t.Fatal("过期例外不得降级")
	}
	// 容器范围不匹配不得降级；匹配时命中。
	activeCfg := testServiceRoleConfig(now, "docker|prod|nginx")
	activeCfg.ExceptionCreatedAt = now.Add(-time.Hour).Format(time.RFC3339)
	activeCfg.ExceptionExpiresAt = now.Add(24 * time.Hour).Format(time.RFC3339)
	p2 := &ServicePolicy{roles: []config.ServiceRoleConfig{activeCfg}}
	wrongScope := ev
	wrongScope.Container = &model.ContainerRef{Key: "docker|prod|other"}
	if got := p2.Apply([]model.BehaviorEvent{wrongScope}, now); got != 0 {
		t.Fatal("容器范围不匹配不得降级")
	}
	rightScope := ev
	rightScope.Container = &model.ContainerRef{Key: "docker|prod|nginx"}
	if got := p2.Apply([]model.BehaviorEvent{rightScope}, now); got != 1 {
		t.Fatal("容器范围精确匹配应命中例外")
	}
	// 完整性/账户链路/健康规则永不降级。
	for _, rule := range []string{"BEH-032", "BEH-033", "BEH-029"} {
		guard := model.BehaviorEvent{
			Rule: rule, Severity: model.Critical, Score: 90, Comm: "nginx",
			Target: "/var/log/nginx/access.log",
			Files:  []model.FileEvent{{Path: "/var/log/nginx/access.log", Comm: "nginx", Exe: "/usr/sbin/nginx"}},
		}
		events := []model.BehaviorEvent{guard}
		if got := p2.Apply(events, now); got != 0 || events[0].Severity != model.Critical {
			t.Fatalf("%s 不得被服务角色例外降级: got=%d ev=%+v", rule, got, events[0])
		}
	}
}

func TestServicePolicyNetworkExceptionExactScope(t *testing.T) {
	now := time.Now()
	p := NewServicePolicy([]config.ServiceRoleConfig{testServiceRoleConfig(now, "")})
	base := model.BehaviorEvent{
		Rule: "BEH-022", Severity: model.High, Score: 65, Comm: "nginx",
		Target: "10.1.2.3:443",
	}
	match := base
	match.Network = []model.NetEvent{{Comm: "nginx", Exe: "/usr/sbin/nginx", Direction: "outbound", Proto: "tcp", RemoteIP: "10.1.2.3", RemotePort: 443}}
	events := []model.BehaviorEvent{match}
	if got := p.Apply(events, now); got != 1 || events[0].Severity != model.Medium {
		t.Fatalf("精确网络例外应命中并降级: got=%d ev=%+v", got, events[0])
	}
	wrongPort := base
	wrongPort.Network = []model.NetEvent{{Comm: "nginx", Exe: "/usr/sbin/nginx", Direction: "outbound", Proto: "tcp", RemoteIP: "10.1.2.3", RemotePort: 4444}}
	if got := p.Apply([]model.BehaviorEvent{wrongPort}, now); got != 0 {
		t.Fatal("非允许端口不得命中网络例外")
	}
	wrongIP := base
	wrongIP.Network = []model.NetEvent{{Comm: "nginx", Exe: "/usr/sbin/nginx", Direction: "outbound", Proto: "tcp", RemoteIP: "203.0.113.9", RemotePort: 443}}
	if got := p.Apply([]model.BehaviorEvent{wrongIP}, now); got != 0 {
		t.Fatal("CIDR 范围外地址不得命中网络例外")
	}
}
