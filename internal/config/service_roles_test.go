package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestServiceRolesParserCompatibleAndDigestStable(t *testing.T) {
	body := `recent_days: 7
service_roles_version: v2
service_roles:
  - name: nginx
    process_names: [nginx, openresty]
    exec_paths: [/usr/sbin/nginx]
    container_scope: docker|prod|nginx
    allowed_children: [nginx, php-fpm]
    allowed_command_patterns: ["nginx -s reload"]
    allowed_network: [outbound:tcp:10.0.0.0/8:443]
    allowed_write_dirs:
      - /var/log/nginx
      - /var/cache/nginx
    allowed_lib_dirs: [/usr/lib/nginx/modules]
    exception_owner: ops-team
    exception_reason: TLS 上游迁移窗口
    exception_created_at: 2026-12-31T00:00:00Z
    exception_expires_at: 2027-01-07T00:00:00Z
    version: r2
proc_state_enabled: true
`
	cfg, err := Load(writeTestConfig(t, body))
	if err != nil {
		t.Fatalf("兼容的 service_roles 配置应解析成功: %v", err)
	}
	if len(cfg.ServiceRoles) != 1 || cfg.ServiceRolesVersion != "v2" {
		t.Fatalf("service_roles 未正确解析: roles=%+v version=%s", cfg.ServiceRoles, cfg.ServiceRolesVersion)
	}
	r := cfg.ServiceRoles[0]
	if r.Name != "nginx" || len(r.ProcessNames) != 2 || len(r.AllowedWriteDirs) != 2 || len(r.AllowedNetwork) != 1 {
		t.Fatalf("角色字段解析缺失: %+v", r)
	}
	if !cfg.Behavior.ProcStateEnabled || cfg.RecentDays != 7 {
		t.Fatalf("service_roles 块不得影响后续顶层配置: %+v", cfg)
	}
	if err := ValidateServiceRole(r); err != nil {
		t.Fatalf("合法角色应通过校验: %v", err)
	}
	first := cfg.ServiceRolesDigest
	cfg2, err := Load(writeTestConfig(t, body))
	if err != nil || cfg2.ServiceRolesDigest != first || len(first) != 64 {
		t.Fatalf("规范化摘要应稳定且为 SHA-256: first=%s second=%s err=%v", first, cfg2.ServiceRolesDigest, err)
	}
	// 修改例外理由必须改变摘要，便于配置变更审计。
	cfg3, err := Load(writeTestConfig(t, strings.Replace(body, "TLS 上游迁移窗口", "紧急回滚窗口", 1)))
	if err != nil || cfg3.ServiceRolesDigest == first {
		t.Fatalf("配置变更应改变摘要: first=%s changed=%s err=%v", first, cfg3.ServiceRolesDigest, err)
	}
}

func TestServiceRolesRejectBroadOrUnboundedExceptions(t *testing.T) {
	base := `service_roles:
  - name: nginx
    process_names: [nginx]
    allowed_network: [outbound:tcp:10.0.0.0/8:443]
    exception_owner: ops
    exception_reason: 变更窗口
    exception_created_at: 2026-12-31T00:00:00Z
    exception_expires_at: 2027-01-07T00:00:00Z
`
	cases := []struct {
		name string
		body string
	}{
		{"process wildcard", strings.Replace(base, "[nginx]", "[ng*]", 1)},
		{"missing exception owner", strings.Replace(base, "exception_owner: ops", "", 1)},
		{"missing expiry", strings.Replace(base, "exception_expires_at: 2027-01-07T00:00:00Z", "", 1)},
		{"unbounded ttl", strings.Replace(base, "2027-01-07T00:00:00Z", "2028-01-07T00:00:00Z", 1)},
		{"expiry before created", strings.Replace(base, "2027-01-07T00:00:00Z", "2026-12-30T00:00:00Z", 1)},
		{"port only network", strings.Replace(base, "outbound:tcp:10.0.0.0/8:443", "443", 1)},
		{"all networks", strings.Replace(base, "outbound:tcp:10.0.0.0/8:443", "outbound:tcp:0.0.0.0/0:443", 1)},
		{"root write dir", base + "    allowed_write_dirs: [/]\n"},
		{"wildcard write dir", base + "    allowed_write_dirs: [/var/www/*]\n"},
		{"broad command pattern", base + "    allowed_command_patterns: [\"*\"]\n"},
		{"container wildcard", base + "    container_scope: docker|prod|*\n"},
		{"syntax error", "service_roles:\n  - name: nginx\n    unknown_block:\n      nested: value\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Load(writeTestConfig(t, tc.body)); err == nil {
				t.Fatalf("不合规配置必须拒绝加载: %s", tc.body)
			}
		})
	}
}

func TestServiceRolesDefaultObserveOnly(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, "recent_days: 3\n"))
	if err != nil || len(cfg.ServiceRoles) != 0 || cfg.ServiceRolesDigest != ServiceRolesDigest(nil) {
		t.Fatalf("默认无服务角色例外，只观察不豁免: roles=%v digest=%s err=%v", cfg.ServiceRoles, cfg.ServiceRolesDigest, err)
	}
}

func TestServiceRoleNetworkRuleValidation(t *testing.T) {
	valid := []string{
		"outbound:tcp:10.0.0.0/8:443",
		"inbound:udp:192.168.1.10:53",
		"outbound:tcp:2001:db8::/32:3306",
	}
	for _, v := range valid {
		if err := validateServiceNetworkRule("nginx", v); err != nil {
			t.Fatalf("合法网络规则被拒绝 %s: %v", v, err)
		}
	}
	invalid := []string{"443", "outbound:tcp:10.0.0.0/8", "outbound:any:10.0.0.0/8:443", "outbound:tcp:0.0.0.0/0:443", "outbound:tcp:10.0.0.0/8:0", "outbound:tcp:10.0.0.0/8:65536"}
	for _, v := range invalid {
		if err := validateServiceNetworkRule("nginx", v); err == nil {
			t.Fatalf("不合规网络规则应拒绝: %s", v)
		}
	}
}
