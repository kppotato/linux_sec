package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ServiceRoleConfig 可配置的服务角色与短期例外策略。
// 设计约束（评审整合版 §5.3）：
//   - 与当前精简 YAML 子集解析器兼容，显式解析并测试嵌套 service_roles 块；
//   - 默认只观察与告警，不自动把新观察到的行为加入白名单；
//   - 宽泛通配、无期限例外、仅用端口单值表达网络策略均被拒绝；
//   - 例外必须精确限定范围，带所有者、理由、创建时间与过期时间。
type ServiceRoleConfig struct {
	Name               string   `yaml:"name"`
	ProcessNames       []string `yaml:"process_names"`
	ExecPaths          []string `yaml:"exec_paths,omitempty"`
	ContainerScope     string   `yaml:"container_scope,omitempty"`
	AllowedChildren    []string `yaml:"allowed_children,omitempty"`
	AllowedCmdPatterns []string `yaml:"allowed_command_patterns,omitempty"`
	AllowedNetwork     []string `yaml:"allowed_network,omitempty"` // direction:proto:cidr:port
	AllowedWriteDirs   []string `yaml:"allowed_write_dirs,omitempty"`
	AllowedLibDirs     []string `yaml:"allowed_lib_dirs,omitempty"`
	ExceptionOwner     string   `yaml:"exception_owner,omitempty"`
	ExceptionReason    string   `yaml:"exception_reason,omitempty"`
	ExceptionCreatedAt string   `yaml:"exception_created_at,omitempty"`
	ExceptionExpiresAt string   `yaml:"exception_expires_at,omitempty"`
	Version            string   `yaml:"version,omitempty"`
}

const (
	serviceRoleMaxExceptions    = 16
	serviceRoleMaxExceptionTTL  = 30 * 24 * time.Hour // 短期例外上限
	serviceRoleMaxListItems     = 64
	serviceRolesDigestVersion   = "v1"
	serviceRoleExactNamePattern = `^[a-z0-9][a-z0-9._-]{0,63}$`
)

var serviceRoleExactNameRe = regexp.MustCompile(serviceRoleExactNamePattern)

// ValidateServiceRole 校验角色配置的精确性与例外边界；任何不合规配置直接拒绝加载。
func ValidateServiceRole(r ServiceRoleConfig) error {
	if !serviceRoleExactNameRe.MatchString(strings.ToLower(strings.TrimSpace(r.Name))) {
		return fmt.Errorf("角色名 %q 必须为精确标识（小写字母/数字/._-）", r.Name)
	}
	if len(r.ProcessNames) == 0 || len(r.ProcessNames) > serviceRoleMaxListItems {
		return fmt.Errorf("角色 %s 必须配置 1~%d 个精确进程名", r.Name, serviceRoleMaxListItems)
	}
	for _, p := range r.ProcessNames {
		if !serviceRoleExactNameRe.MatchString(strings.ToLower(strings.TrimSpace(p))) {
			return fmt.Errorf("角色 %s 进程名 %q 必须为精确名称（禁止通配符/路径）", r.Name, p)
		}
	}
	for _, field := range []struct {
		name   string
		values []string
	}{
		{"exec_paths", r.ExecPaths},
		{"allowed_children", r.AllowedChildren},
		{"allowed_write_dirs", r.AllowedWriteDirs},
		{"allowed_lib_dirs", r.AllowedLibDirs},
	} {
		if len(field.values) > serviceRoleMaxListItems {
			return fmt.Errorf("角色 %s 的 %s 超过 %d 项上限", r.Name, field.name, serviceRoleMaxListItems)
		}
		for _, v := range field.values {
			if err := validateServiceRoleExactValue(r.Name, field.name, v); err != nil {
				return err
			}
		}
	}
	if r.ContainerScope != "" {
		if strings.ContainsAny(r.ContainerScope, "*?") || strings.Count(r.ContainerScope, "|") > 2 {
			return fmt.Errorf("角色 %s 的 container_scope 必须为精确容器范围（禁止通配符）", r.Name)
		}
	}
	for _, p := range r.AllowedCmdPatterns {
		if len(strings.TrimSpace(p)) < 3 || strings.ContainsAny(p, "*?") {
			return fmt.Errorf("角色 %s 的命令特征 %q 必须为精确字面子串（禁止宽泛通配）", r.Name, p)
		}
	}
	for _, n := range r.AllowedNetwork {
		if err := validateServiceNetworkRule(r.Name, n); err != nil {
			return err
		}
	}
	// 任何例外字段出现都要求完整四元组；无期限/宽泛例外一律拒绝。
	hasAny := r.ExceptionOwner != "" || r.ExceptionReason != "" || r.ExceptionCreatedAt != "" || r.ExceptionExpiresAt != ""
	if hasAny {
		if strings.TrimSpace(r.ExceptionOwner) == "" || strings.TrimSpace(r.ExceptionReason) == "" ||
			strings.TrimSpace(r.ExceptionCreatedAt) == "" || strings.TrimSpace(r.ExceptionExpiresAt) == "" {
			return fmt.Errorf("角色 %s 的例外必须同时具备所有者、理由、创建时间与过期时间", r.Name)
		}
		created, err1 := time.Parse(time.RFC3339, strings.TrimSpace(r.ExceptionCreatedAt))
		expires, err2 := time.Parse(time.RFC3339, strings.TrimSpace(r.ExceptionExpiresAt))
		if err1 != nil || err2 != nil {
			return fmt.Errorf("角色 %s 的例外时间必须为 RFC3339 格式", r.Name)
		}
		if !expires.After(created) || expires.Sub(created) > serviceRoleMaxExceptionTTL {
			return fmt.Errorf("角色 %s 的例外有效期必须大于 0 且不超过 %s（短期例外）", r.Name, serviceRoleMaxExceptionTTL)
		}
	}
	return nil
}

func validateServiceRoleExactValue(role, field, v string) error {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, "*?") {
		return fmt.Errorf("角色 %s 的 %s 值 %q 为空或含通配符", role, field, v)
	}
	switch field {
	case "exec_paths":
		if !strings.HasPrefix(v, "/") {
			return fmt.Errorf("角色 %s 的 exec_paths 必须为绝对路径: %s", role, v)
		}
	case "allowed_children":
		if !serviceRoleExactNameRe.MatchString(strings.ToLower(v)) {
			return fmt.Errorf("角色 %s 的 allowed_children 必须为精确进程名: %s", role, v)
		}
	case "allowed_write_dirs", "allowed_lib_dirs":
		if !strings.HasPrefix(v, "/") || v == "/" || strings.Contains(v, "..") {
			return fmt.Errorf("角色 %s 的 %s 必须为非根绝对路径且不含 ..: %s", role, field, v)
		}
	}
	return nil
}

// validateServiceNetworkRule 要求 direction:proto:cidr:port 四元组，拒绝单端口或 0.0.0.0/0 宽泛策略。
// CIDR 支持 IPv4 与 IPv6（IPv6 含冒号，因此按前两个字段与最后一个端口切分）。
func validateServiceNetworkRule(role, raw string) error {
	raw = strings.TrimSpace(raw)
	first := strings.Index(raw, ":")
	second := -1
	if first >= 0 {
		if i := strings.Index(raw[first+1:], ":"); i >= 0 {
			second = first + 1 + i
		}
	}
	last := strings.LastIndex(raw, ":")
	if first < 0 || second < 0 || last <= second {
		return fmt.Errorf("角色 %s 的网络规则 %q 必须为 direction:proto:cidr:port 四元组（禁止单端口或宽泛策略）", role, raw)
	}
	dir := raw[:first]
	proto := raw[first+1 : second]
	target := raw[second+1 : last]
	portStr := raw[last+1:]
	if dir != "outbound" && dir != "inbound" {
		return fmt.Errorf("角色 %s 的网络方向 %q 仅支持 outbound/inbound", role, dir)
	}
	if proto != "tcp" && proto != "udp" {
		return fmt.Errorf("角色 %s 的网络协议 %q 仅支持 tcp/udp", role, proto)
	}
	if target == "" || strings.ContainsAny(target, "*?") {
		return fmt.Errorf("角色 %s 的网络目标 %q 为空或含通配符", role, target)
	}
	var cidr *net.IPNet
	var err error
	if strings.Contains(target, "/") {
		_, cidr, err = net.ParseCIDR(target)
	} else {
		ip := net.ParseIP(target)
		if ip == nil {
			err = fmt.Errorf("无法解析 IP")
		} else {
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			cidr = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		}
	}
	if err != nil || cidr == nil {
		return fmt.Errorf("角色 %s 的网络目标 %q 非法", role, target)
	}
	ones, bits := cidr.Mask.Size()
	if bits > 0 && ones == 0 {
		return fmt.Errorf("角色 %s 的网络目标 %q 为全网通配，禁止作为例外范围", role, target)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("角色 %s 的网络端口 %q 必须为 1~65535", role, portStr)
	}
	return nil
}

// parseServiceRoles 解析顶层 service_roles: 下的缩进块列表（与精简 YAML 子集一致）。
// 仅支持每角色一层键与一层列表项，不支持任意嵌套映射；不合规语法显式报错，不静默忽略。
func parseServiceRoles(lines []string) ([]ServiceRoleConfig, error) {
	var roles []ServiceRoleConfig
	var cur *ServiceRoleConfig
	pendingList := ""
	flush := func() {
		if cur != nil {
			roles = append(roles, *cur)
			cur = nil
		}
		pendingList = ""
	}
	for _, raw := range lines {
		line := strings.TrimSpace(stripComment(raw))
		if line == "" {
			continue
		}
		trimmed := strings.TrimPrefix(line, "- ")
		if strings.HasPrefix(line, "- ") && strings.HasPrefix(trimmed, "name:") {
			flush()
			name := strings.TrimSpace(unquote(strings.TrimPrefix(trimmed, "name:")))
			cur = &ServiceRoleConfig{Name: name}
			continue
		}
		if strings.HasPrefix(line, "- ") && pendingList != "" && cur != nil {
			v := strings.TrimSpace(unquote(strings.TrimPrefix(line, "- ")))
			appendRoleListItem(cur, pendingList, v)
			continue
		}
		idx := strings.Index(line, ":")
		if idx < 0 || cur == nil {
			return nil, fmt.Errorf("service_roles 块语法错误: %q", line)
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if !isKnownServiceRoleField(key) {
			return nil, fmt.Errorf("service_roles 块包含未知字段 %q", key)
		}
		setRoleField(cur, key, val)
		if val == "" {
			pendingList = key
		} else {
			pendingList = ""
		}
	}
	flush()
	if len(roles) > serviceRoleMaxExceptions {
		return nil, fmt.Errorf("service_roles 数量超过 %d 上限", serviceRoleMaxExceptions)
	}
	seen := map[string]bool{}
	for _, r := range roles {
		if err := ValidateServiceRole(r); err != nil {
			return nil, err
		}
		name := strings.ToLower(strings.TrimSpace(r.Name))
		if seen[name] {
			return nil, fmt.Errorf("service_roles 角色名重复: %s", name)
		}
		seen[name] = true
	}
	return roles, nil
}

func isKnownServiceRoleField(key string) bool {
	switch key {
	case "name", "process_names", "exec_paths", "container_scope", "allowed_children",
		"allowed_command_patterns", "allowed_network", "allowed_write_dirs", "allowed_lib_dirs",
		"exception_owner", "exception_reason", "exception_created_at", "exception_expires_at", "version":
		return true
	}
	return false
}

func setRoleField(r *ServiceRoleConfig, key, val string) {
	switch key {
	case "name":
		r.Name = unquote(val)
	case "process_names":
		r.ProcessNames = parseRoleInlineList(val)
	case "exec_paths":
		r.ExecPaths = parseRoleInlineList(val)
	case "container_scope":
		r.ContainerScope = unquote(val)
	case "allowed_children":
		r.AllowedChildren = parseRoleInlineList(val)
	case "allowed_command_patterns":
		r.AllowedCmdPatterns = parseRoleInlineList(val)
	case "allowed_network":
		r.AllowedNetwork = parseRoleInlineList(val)
	case "allowed_write_dirs":
		r.AllowedWriteDirs = parseRoleInlineList(val)
	case "allowed_lib_dirs":
		r.AllowedLibDirs = parseRoleInlineList(val)
	case "exception_owner":
		r.ExceptionOwner = unquote(val)
	case "exception_reason":
		r.ExceptionReason = unquote(val)
	case "exception_created_at":
		r.ExceptionCreatedAt = unquote(val)
	case "exception_expires_at":
		r.ExceptionExpiresAt = unquote(val)
	case "version":
		r.Version = unquote(val)
	}
}

func appendRoleListItem(r *ServiceRoleConfig, key, val string) {
	switch key {
	case "process_names":
		r.ProcessNames = append(r.ProcessNames, val)
	case "exec_paths":
		r.ExecPaths = append(r.ExecPaths, val)
	case "allowed_children":
		r.AllowedChildren = append(r.AllowedChildren, val)
	case "allowed_command_patterns":
		r.AllowedCmdPatterns = append(r.AllowedCmdPatterns, val)
	case "allowed_network":
		r.AllowedNetwork = append(r.AllowedNetwork, val)
	case "allowed_write_dirs":
		r.AllowedWriteDirs = append(r.AllowedWriteDirs, val)
	case "allowed_lib_dirs":
		r.AllowedLibDirs = append(r.AllowedLibDirs, val)
	}
}

func parseRoleInlineList(val string) []string {
	val = strings.TrimSpace(val)
	if !strings.HasPrefix(val, "[") || !strings.HasSuffix(val, "]") {
		if val == "" {
			return nil
		}
		return []string{unquote(val)}
	}
	inner := strings.TrimSpace(val[1 : len(val)-1])
	if inner == "" {
		return nil
	}
	out := make([]string, 0, 4)
	for _, part := range strings.Split(inner, ",") {
		if s := strings.TrimSpace(unquote(part)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ServiceRolesDigest 返回服务角色策略的规范化版本摘要，用于配置变更审计与版本核对。
func ServiceRolesDigest(roles []ServiceRoleConfig) string {
	var normalized []string
	for _, r := range roles {
		lines := []string{
			"name=" + r.Name,
			"process_names=" + strings.Join(r.ProcessNames, ","),
			"exec_paths=" + strings.Join(r.ExecPaths, ","),
			"container_scope=" + r.ContainerScope,
			"allowed_children=" + strings.Join(r.AllowedChildren, ","),
			"allowed_command_patterns=" + strings.Join(r.AllowedCmdPatterns, ","),
			"allowed_network=" + strings.Join(r.AllowedNetwork, ","),
			"allowed_write_dirs=" + strings.Join(r.AllowedWriteDirs, ","),
			"allowed_lib_dirs=" + strings.Join(r.AllowedLibDirs, ","),
			"exception_owner=" + r.ExceptionOwner,
			"exception_reason=" + r.ExceptionReason,
			"exception_created_at=" + r.ExceptionCreatedAt,
			"exception_expires_at=" + r.ExceptionExpiresAt,
			"version=" + r.Version,
		}
		sort.Strings(lines)
		normalized = append(normalized, strings.Join(lines, "|"))
	}
	sort.Strings(normalized)
	sum := sha256.Sum256([]byte(serviceRolesDigestVersion + "\n" + strings.Join(normalized, "\n")))
	return hex.EncodeToString(sum[:])
}
