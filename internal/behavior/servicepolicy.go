package behavior

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/config"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// ServicePolicy 基于可配置服务角色对命中的精确短期例外做"降级但保留"处理。
// 默认只观察与告警：未显式配置例外时不对任何事件降级，也绝不把新观察到的行为自动加入白名单。
// 命中例外的事件仍保留完整证据与审计记录，最低保持 Low，不丢弃、不归零。
type ServicePolicy struct {
	roles []config.ServiceRoleConfig
}

func NewServicePolicy(roles []config.ServiceRoleConfig) *ServicePolicy {
	if len(roles) == 0 {
		return nil
	}
	cp := make([]config.ServiceRoleConfig, 0, len(roles))
	for _, r := range roles {
		if err := config.ValidateServiceRole(r); err != nil {
			continue // 不合规角色绝不生效
		}
		cp = append(cp, r)
	}
	if len(cp) == 0 {
		return nil
	}
	return &ServicePolicy{roles: cp}
}

// Status 返回当前生效与已过期的例外数量（用于健康状态与覆盖率展示）。
func (p *ServicePolicy) Status(now time.Time) (active, expired int) {
	if p == nil {
		return 0, 0
	}
	for _, r := range p.roles {
		if r.ExceptionOwner == "" {
			continue
		}
		if isServiceRoleExceptionActive(r, now) {
			active++
		} else {
			expired++
		}
	}
	return active, expired
}

// neverDowngradeRules 这些规则保留原始严重度：完整性偏离、采集健康、账户链路提权不因角色例外降级。
var neverDowngradeRules = map[string]bool{
	"BEH-029": true,
	"BEH-032": true,
	"BEH-033": true,
}

// Apply 原地降级命中精确短期例外的事件；返回实际命中的次数。事件永不被删除。
func (p *ServicePolicy) Apply(events []model.BehaviorEvent, now time.Time) int {
	if p == nil || len(events) == 0 {
		return 0
	}
	matched := 0
	for i := range events {
		ev := &events[i]
		if neverDowngradeRules[ev.Rule] || ev.Rule == "" {
			continue
		}
		comm := normalizeComm(ev.Comm)
		if comm == "" && len(ev.Files) > 0 {
			comm = normalizeComm(ev.Files[0].Comm)
		}
		if comm == "" && len(ev.Network) > 0 {
			comm = normalizeComm(ev.Network[0].Comm)
		}
		if comm == "" {
			continue
		}
		for _, role := range p.roles {
			if !roleMatchesProcess(role, comm, ev) || !isServiceRoleExceptionActive(role, now) {
				continue
			}
			if !eventMatchesRoleScope(role, ev) {
				continue
			}
			downgradeEvent(ev, role)
			matched++
			break
		}
	}
	return matched
}

func isServiceRoleExceptionActive(r config.ServiceRoleConfig, now time.Time) bool {
	if strings.TrimSpace(r.ExceptionOwner) == "" || strings.TrimSpace(r.ExceptionExpiresAt) == "" {
		return false
	}
	created, err1 := time.Parse(time.RFC3339, strings.TrimSpace(r.ExceptionCreatedAt))
	expires, err2 := time.Parse(time.RFC3339, strings.TrimSpace(r.ExceptionExpiresAt))
	if err1 != nil || err2 != nil {
		return false
	}
	return !now.Before(created) && now.Before(expires)
}

func roleMatchesProcess(r config.ServiceRoleConfig, comm string, ev *model.BehaviorEvent) bool {
	found := false
	for _, name := range r.ProcessNames {
		if strings.EqualFold(comm, normalizeComm(name)) {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	if r.ContainerScope != "" && ContainerKey(ev.Container) != r.ContainerScope {
		return false
	}
	if len(r.ExecPaths) > 0 {
		exe := ""
		if len(ev.Files) > 0 {
			exe = ev.Files[0].Exe
		}
		if exe == "" && len(ev.Network) > 0 {
			exe = ev.Network[0].Exe
		}
		if exe == "" {
			for _, e := range ev.Evidence {
				if e.Kind == "exe" {
					exe = e.Value
					break
				}
			}
		}
		if exe == "" {
			return false
		}
		hit := false
		for _, p := range r.ExecPaths {
			if exe == p {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func eventMatchesRoleScope(r config.ServiceRoleConfig, ev *model.BehaviorEvent) bool {
	meta := RuleMetaOf(ev.Rule)
	switch meta.Kind {
	case "file":
		targets := []string{ev.Target}
		for _, f := range ev.Files {
			targets = append(targets, f.Path, f.OldPath)
		}
		for _, e := range ev.Evidence {
			if e.Kind == "file" || e.Kind == "exe" {
				targets = append(targets, e.Value)
			}
		}
		dirs := r.AllowedWriteDirs
		if ev.Rule == "BEH-023" || ev.Rule == "BEH-026" {
			dirs = r.AllowedLibDirs
		}
		return pathInAllowedDirs(targets, dirs)
	case "net":
		if len(r.AllowedNetwork) == 0 {
			return false
		}
		for _, n := range ev.Network {
			if networkInAllowedRules(r.AllowedNetwork, n) {
				return true
			}
		}
		return false
	default:
		// 入口/行为类：要求命中精确允许子进程或允许命令特征。
		for _, child := range r.AllowedChildren {
			if strings.Contains(ev.Target, child) || strings.Contains(ev.Detail, "comm="+child) {
				return true
			}
		}
		if len(r.AllowedCmdPatterns) > 0 {
			for _, e := range ev.Evidence {
				if e.Kind != "cmdline" {
					continue
				}
				for _, pat := range r.AllowedCmdPatterns {
					if strings.Contains(e.Value, pat) {
						return true
					}
				}
			}
		}
		return false
	}
}

func pathInAllowedDirs(targets, dirs []string) bool {
	if len(dirs) == 0 {
		return false
	}
	for _, t := range targets {
		p := strings.Fields(strings.TrimSpace(t))
		if len(p) == 0 {
			continue
		}
		candidate := strings.TrimSpace(strings.Split(p[0], "(")[0])
		if !strings.HasPrefix(candidate, "/") {
			continue
		}
		for _, d := range dirs {
			if candidate == d || strings.HasPrefix(candidate, strings.TrimRight(d, "/")+"/") {
				return true
			}
		}
	}
	return false
}

func networkInAllowedRules(rules []string, n model.NetEvent) bool {
	for _, raw := range rules {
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
			continue
		}
		if raw[:first] != n.Direction || raw[first+1:second] != n.Proto {
			continue
		}
		target := raw[second+1 : last]
		port, err := strconv.Atoi(raw[last+1:])
		if err != nil {
			continue
		}
		ip := net.ParseIP(n.RemoteIP)
		if ip == nil {
			ip = net.ParseIP(n.LocalIP)
		}
		if ip == nil {
			continue
		}
		if strings.Contains(target, "/") {
			_, cidr, err := net.ParseCIDR(target)
			if err != nil || !cidr.Contains(ip) {
				continue
			}
		} else if !ip.Equal(net.ParseIP(target)) {
			continue
		}
		if n.RemotePort == port || n.LocalPort == port {
			return true
		}
	}
	return false
}

func downgradeEvent(ev *model.BehaviorEvent, r config.ServiceRoleConfig) {
	oldSev := ev.Severity
	switch ev.Severity {
	case model.Critical:
		ev.Severity = model.High
	case model.High:
		ev.Severity = model.Medium
	case model.Medium:
		ev.Severity = model.Low
	default:
		ev.Severity = model.Low
	}
	if ev.Score > 20 {
		ev.Score -= 20
	}
	if ev.Score < 10 {
		ev.Score = 10
	}
	if len(ev.Evidence) < 32 {
		ev.Evidence = append(ev.Evidence, model.Evidence{
			Kind: "service_role_exception",
			Value: fmt.Sprintf("role=%s owner=%s expires=%s version=%s（观察模式：仅降级保留审计记录，不丢弃、不自动加白）",
				r.Name, r.ExceptionOwner, r.ExceptionExpiresAt, r.Version),
		})
	}
	ev.Detail += fmt.Sprintf("；命中精确短期例外 %s（原等级 %s → %s，所有者 %s，到期 %s，仅观察不豁免）",
		r.Name, oldSev, ev.Severity, r.ExceptionOwner, r.ExceptionExpiresAt)
}
