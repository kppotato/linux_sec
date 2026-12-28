package checks

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/model"
	"mtime.com/linux_Sentinel_Sec/internal/sysinfo"
)

func init() {
	Register(Check{
		Name:   "service",
		Prefix: "SVC",
		Title:  "服务角色识别与数据库服务暴露面（MySQL/TiDB/Redis 等）",
		Run:    runServiceCheck,
	})
}

// runServiceCheck 识别主机承载的服务角色，并对数据库类服务的暴露面、运行权限做提示。
// 数据库服务器 / TiDB 节点是合法业务形态：只做角色标注与暴露面提示，不把数据库进程当可疑进程。
func runServiceCheck(ctx *Context) {
	root := ctx.Root
	procs := sysinfo.ListProcs(root)
	if len(procs) == 0 {
		ctx.Note("service", "未发现 /proc，跳过服务角色识别")
		return
	}
	roles := sysinfo.DetectRoles(root)
	if len(roles) == 0 {
		ctx.Note("service", "未识别到已知服务角色")
		return
	}

	// 1. 角色清单（提示级）。
	labels := make([]string, 0, len(roles))
	hasDB := false
	for _, r := range roles {
		labels = append(labels, sysinfo.RoleLabel(r)+" ("+r+")")
		if sysinfo.IsDBRole(r) {
			hasDB = true
		}
	}
	ctx.Add("service", model.Info, "识别到主机服务角色", "服务进程清单",
		strings.Join(labels, ", "), "角色用于巡检基线与误报压制；如与实际不符请核对进程")

	// 2. 数据库类进程：运行用户与监听地址。
	dbProcs := map[string]sysinfo.ProcSummary{}
	for _, p := range procs {
		role, ok := roleForProc(p)
		if !ok || !sysinfo.IsDBRole(role) {
			continue
		}
		if _, exists := dbProcs[role]; !exists {
			dbProcs[role] = p
		}
	}
	for role, p := range dbProcs {
		label := fmt.Sprintf("pid=%d %s (%s)", p.PID, p.Name, sysinfo.RoleLabel(role))
		if p.UID == 0 {
			sev := model.Medium
			if strings.HasPrefix(role, "database:mysql") || role == "database:mariadb" || role == "database:postgresql" || role == "database:mongodb" {
				sev = model.High
			}
			ctx.AddMITRE("service", sev, "数据库服务进程以 root 身份运行", label,
				"uid=0，cmdline="+truncate(p.Cmdline, 160),
				"为数据库创建专用低权限用户运行（如 mysql/tidb 用户），并收紧数据目录权限", "T1078")
		}
	}

	// 3. 数据库服务对外监听暴露面。
	if hasDB {
		listeners := parseListeners(ctx)
		reported := map[int]bool{}
		for _, l := range listeners {
			if !sysinfo.KnownDBPorts[l.port] {
				continue
			}
			// 只关注对外地址（0.0.0.0 / :: / 非回环）。
			if l.ip == "127.0.0.1" || l.ip == "::1" {
				continue
			}
			if reported[l.port] {
				continue
			}
			reported[l.port] = true
			addr := net.JoinHostPort(l.ip, strconv.Itoa(l.port))
			ctx.AddMITRE("service", model.Medium, fmt.Sprintf("数据库/缓存端口 %d 监听所有地址", l.port),
				fmt.Sprintf("%s (%s)", addr, l.proto),
				fmt.Sprintf("%s 监听 %s，数据库类服务器常见端口应仅对可信内网开放", l.proto, addr),
				"通过防火墙/安全组限制来源网段；应用与数据库同机部署时绑定 127.0.0.1；TiDB 集群端口(2379/2380/4000/20160)仅放通集群内网", "T1133")
		}
	}
	ctx.Note("service", fmt.Sprintf("识别角色: %s", strings.Join(roles, ", ")))
}

// roleForProc 把进程映射为角色（与 sysinfo.DetectRoles 同规则，便于取进程详情）。
func roleForProc(p sysinfo.ProcSummary) (string, bool) {
	name := strings.ToLower(strings.TrimSpace(p.Name))
	base := ""
	if fields := strings.Fields(p.Cmdline); len(fields) > 0 {
		base = fields[0]
		if idx := strings.LastIndex(base, "/"); idx >= 0 {
			base = base[idx+1:]
		}
		base = strings.ToLower(base)
	}
	for _, cand := range []string{name, base} {
		if cand == "" {
			continue
		}
		if strings.HasPrefix(cand, "database:") {
			return cand, true
		}
		if r, ok := sysinfo.RoleOfProc(cand); ok {
			return r, true
		}
	}
	return "", false
}
