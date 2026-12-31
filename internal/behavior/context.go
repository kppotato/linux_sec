package behavior

import (
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/containers"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// attachContext 为事件补齐身份/上下文/评分/脱敏/EventID。
func attachContext(ev *model.BehaviorEvent, hostID string, p *Proc) {
	if ev == nil {
		return
	}
	meta := RuleMetaOf(ev.Rule)
	if ev.Kind == "" {
		ev.Kind = meta.Kind
	}
	if ev.BaseScore == 0 {
		ev.BaseScore = meta.BaseScore
	}
	if ev.Score == 0 {
		ev.Score = ScoreOf(ev.Rule, ev.Severity)
	}
	ev.Detail = Redact(ev.Detail)
	ev.Target = Redact(ev.Target)
	ev.Chain = RedactChain(ev.Chain)
	if p != nil {
		key := model.ProcessKey{HostID: hostID, PID: p.PID, StartTime: p.StartTime, Incomplete: p.IdentityIncomplete}
		ev.Proc = &key
		if ev.Comm == "" {
			ev.Comm = p.Comm
		}
		if ev.Container == nil {
			ev.Container = p.Container
		}
		ev.Evidence = append(ev.Evidence, procEvidence(p)...)
		if ev.Source == "" {
			ev.Source = "proc-snapshot"
		}
	}
	if ev.EventID == "" {
		var key model.ProcessKey
		if ev.Proc != nil {
			key = *ev.Proc
		}
		ev.EventID = EventID(ev.Rule, ev.Pattern+"|"+ev.Target, key, ev.Time)
	}
	if ev.TimeSource == "" {
		ev.TimeSource = "agent_wall"
	}
}

func procEvidence(p *Proc) []model.Evidence {
	var out []model.Evidence
	if p.Cmdline != "" {
		out = append(out, model.Evidence{Kind: "cmdline", Value: Redact(p.Cmdline)})
	}
	if p.Exe != "" {
		out = append(out, model.Evidence{Kind: "exe", Value: p.Exe})
	}
	if p.Cwd != "" {
		out = append(out, model.Evidence{Kind: "cwd", Value: p.Cwd})
	}
	if p.PPID > 0 {
		out = append(out, model.Evidence{Kind: "parent", Value: "ppid=" + itoa(p.PPID)})
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// normalizeComm 规范化进程名（小写、去角色后缀、去路径）。
func normalizeComm(comm string) string {
	c := strings.ToLower(strings.TrimSpace(comm))
	if i := strings.IndexAny(c, ": "); i > 0 {
		c = c[:i]
	}
	if i := strings.LastIndex(c, "/"); i >= 0 {
		c = c[i+1:]
	}
	return c
}

// ServiceRole 返回服务角色：web / db / middleware / cache；非服务进程返回空。
func ServiceRole(comm string) string {
	c := normalizeComm(comm)
	if c == "" {
		return ""
	}
	switch {
	case matchProc(webServiceProcs, c):
		return "web"
	case matchProc(dbServiceProcs, c):
		return "db"
	case matchProc(middlewareProcs, c):
		return "middleware"
	case matchProc(cacheProcs, c):
		return "cache"
	}
	return ""
}

// IsServiceProc 判断是否服务角色进程。
func IsServiceProc(comm string) bool { return ServiceRole(comm) != "" }

// isWebService 判断是否 Web 类服务进程。
func isWebService(comm string) bool { return ServiceRole(comm) == "web" }

// isDBServer 判断是否数据库类服务进程（用于数据库模块/UDF 规则）。
func isDBServer(comm string) bool {
	r := ServiceRole(comm)
	return r == "db" || r == "cache"
}

// serviceFromChain 从进程链（根→叶）中找到最近的服务进程，返回其下标；没有则 -1。
func serviceFromChain(chain []model.ProcNode) int {
	for i := len(chain) - 1; i >= 0; i-- {
		if IsServiceProc(chain[i].Comm) {
			return i
		}
	}
	return -1
}

// ContainerKey 返回容器逻辑身份键。
func ContainerKey(c *model.ContainerRef) string {
	if c == nil {
		return ""
	}
	if c.Key != "" {
		return c.Key
	}
	return containers.MakeContainerKey(c.Runtime, c.Pod, c.Name)
}

// CorrelationKey 生成关联键：主机 + 容器逻辑身份 + 服务。
func CorrelationKey(hostID string, c *model.ContainerRef, service string) string {
	ck := ContainerKey(c)
	if ck == "" {
		ck = "host"
	}
	if service == "" {
		service = "unknown"
	}
	return hostID + "|" + ck + "|" + service
}

// ProcRefFromProc 由 Proc 构造展示引用。
func ProcRefFromProc(p Proc, hostID string) *model.ProcRef {
	return &model.ProcRef{
		PID:     p.PID,
		PPID:    p.PPID,
		Comm:    p.Comm,
		Exe:     p.Exe,
		Cmdline: Redact(p.Cmdline),
		UID:     p.UID,
		Cwd:     p.Cwd,
		Key:     model.ProcessKey{HostID: hostID, PID: p.PID, StartTime: p.StartTime, Incomplete: p.IdentityIncomplete || p.StartTime == 0},
	}
}

// ProcRefFromNode 由进程链节点构造展示引用。
func ProcRefFromNode(n model.ProcNode, hostID string) *model.ProcRef {
	return &model.ProcRef{
		PID:     n.PID,
		PPID:    n.PPID,
		Comm:    n.Comm,
		Exe:     n.Exe,
		Cmdline: Redact(n.Cmdline),
		UID:     n.UID,
		Key:     model.ProcessKey{HostID: hostID, PID: n.PID, StartTime: n.StartTime, Incomplete: n.StartTime == 0},
	}
}

// extra service procs（中间件/缓存），补充到原有 web/db 集合。
var middlewareProcs = map[string]bool{
	"rabbitmq-server": true, "beam.smp": true, "kafka": true, "zookeeper": true,
	"envoy": true, "traefik": true, "haproxy": true, "caddy": true,
	"jenkins": true, "gitlab-runner": true, "gitlab-workhorse": true, "gitea": true,
}

var cacheProcs = map[string]bool{
	"redis-server": true, "memcached": true, "etcd": true, "consul": true,
}
