package checks

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/model"
	"mtime.com/linux_Sentinel_Sec/internal/sysinfo"
)

func init() {
	Register(Check{
		Name:   "process",
		Prefix: "PROC",
		Title:  "进程与网络监听（/proc 进程画像、监听端口、可疑命令行）",
		Run:    runProcessCheck,
	})
}

type procInfo struct {
	PID     int
	Name    string
	UID     int
	PPID    int
	Cmdline string
	Exe     string
	Cwd     string
	Environ []string
}

func runProcessCheck(ctx *Context) {
	root := ctx.Root
	if !root.Exists("/proc") {
		ctx.Note("process", "未发现 /proc，跳过进程与端口检查（离线根目录模式）")
		return
	}
	entries, err := root.ReadDir("/proc")
	if err != nil {
		ctx.Note("process", "无法读取 /proc: "+err.Error())
		return
	}

	var procs []procInfo
	socketOwner := map[string]string{} // socket inode -> "pid(comm)"

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		base := "/proc/" + e.Name()
		p := procInfo{PID: pid}
		if b, err := root.ReadFile(base + "/cmdline"); err == nil {
			p.Cmdline = strings.TrimSpace(strings.ReplaceAll(strings.TrimRight(string(b), "\x00"), "\x00", " "))
		}
		if b, err := root.ReadFile(base + "/comm"); err == nil {
			p.Name = strings.TrimSpace(string(b))
		}
		if lines, err := root.ReadLines(base + "/status"); err == nil {
			for _, l := range lines {
				switch {
				case strings.HasPrefix(l, "Name:"):
					if p.Name == "" {
						p.Name = strings.TrimSpace(strings.TrimPrefix(l, "Name:"))
					}
				case strings.HasPrefix(l, "PPid:"):
					p.PPID, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l, "PPid:")))
				case strings.HasPrefix(l, "Uid:"):
					fs := strings.Fields(strings.TrimPrefix(l, "Uid:"))
					if len(fs) > 0 {
						p.UID, _ = strconv.Atoi(fs[0])
					}
				}
			}
		}
		if target, err := os.Readlink(root.Path(base + "/exe")); err == nil {
			p.Exe = target
		}
		if target, err := os.Readlink(root.Path(base + "/cwd")); err == nil {
			p.Cwd = target
		}
		if b, err := root.ReadFile(base + "/environ"); err == nil && len(b) > 0 {
			p.Environ = strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		}
		procs = append(procs, p)

		// 记录 socket inode 属主，用于端口→进程映射。
		if fds, err := root.ReadDir(base + "/fd"); err == nil {
			for _, fd := range fds {
				if link, err := os.Readlink(root.Path(base + "/fd/" + fd.Name())); err == nil {
					if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
						inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
						socketOwner[inode] = fmt.Sprintf("pid=%d(%s)", p.PID, p.Name)
					}
				}
			}
		}
	}

	// ---------- 进程画像检查 ----------
	for _, p := range procs {
		label := fmt.Sprintf("pid=%d %s", p.PID, p.Name)
		if p.Cmdline != "" {
			label += " cmd=" + truncate(p.Cmdline, 160)
		}

		// 1) 可执行文件已被删除（无文件落地 / 内存马常见特征）。
		if strings.HasSuffix(p.Exe, " (deleted)") {
			ctx.AddMITRE("process", model.High, "进程可执行文件已被删除", label,
				"exe="+p.Exe+"，cwd="+p.Cwd,
				"立即 dump 进程内存与 /proc/<pid>/maps 取证，保留样本后再终止进程", "T1036")
		}
		// 2) 从可写目录运行的可执行文件。
		if p.Exe != "" && !strings.HasSuffix(p.Exe, " (deleted)") {
			for _, dir := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
				if strings.HasPrefix(p.Exe, dir) {
					ctx.AddMITRE("process", model.High, "进程从可写目录执行", label,
						"exe="+p.Exe+"，uid="+strconv.Itoa(p.UID)+"，ppid="+strconv.Itoa(p.PPID),
						"确认为何从临时目录运行；非运维行为按恶意进程处置并保留文件", "T1059")
					break
				}
			}
		}
		// 3) 已知挖矿/后门进程名。
		if knownMalwareNames[strings.ToLower(p.Name)] {
			ctx.AddMITRE("process", model.Critical, "进程名命中已知挖矿/后门家族", label,
				"name="+p.Name+"，exe="+p.Exe+"，uid="+strconv.Itoa(p.UID),
				"隔离主机并取证：保存 /proc/<pid>/exe、cmdline、maps 后终止进程，排查 cron/systemd 持久化", "T1496")
		}
		// 4) 命令行可疑特征。
		if hits := MatchProcess(p.Cmdline); len(hits) > 0 {
			sev := model.High
			for _, h := range hits {
				if strings.Contains(h, "反弹") || strings.Contains(h, "挖矿") {
					sev = model.Critical
				}
			}
			ctx.AddMITRE("process", sev, "进程命令行包含可疑特征（"+strings.Join(hits, "、")+")", label,
				truncate(p.Cmdline, 260), "确认进程来源；若为异常会话立即阻断来源 IP 并保留现场", "T1059.004")
		}
		// 5) 环境变量注入。
		for _, env := range p.Environ {
			if strings.HasPrefix(env, "LD_PRELOAD=") && strings.TrimPrefix(env, "LD_PRELOAD=") != "" {
				ctx.AddMITRE("process", model.High, "进程环境变量存在 LD_PRELOAD 注入", label,
					env, "检查对应 .so 是否为恶意劫持库，并排查 /etc/ld.so.preload 与启动脚本", "T1574.006")
			}
		}
	}

	// ---------- 监听端口 ----------
	listeners := parseListeners(ctx)
	publicPorts := []string{}
	for _, l := range listeners {
		owner := socketOwner[l.inode]
		ownerText := "属主未知（可能已退出或权限不足）"
		if owner != "" {
			ownerText = owner
		}
		addr := net.JoinHostPort(l.ip, strconv.Itoa(l.port))
		sev := model.Info
		title := fmt.Sprintf("监听敏感/可疑端口 %d", l.port)
		if containsPort(ctx.Cfg.SuspiciousPorts, l.port) {
			sev = model.Medium
			// 数据库/缓存类服务进程监听其业务端口属于正常形态，降级为提示。
			if owner != "" && sysinfo.IsDBProcName(ownerProcName(owner)) {
				sev = model.Info
				title = fmt.Sprintf("监听数据库/缓存服务端口 %d", l.port)
			}
		}
		if sev != model.Info {
			ctx.AddMITRE("process", sev, title,
				fmt.Sprintf("%s(%s)", addr, l.proto),
				fmt.Sprintf("%s %s，%s", l.proto, addr, ownerText),
				"确认该端口对应的服务与业务用途；非预期服务立即停止并排查进程来源", "T1571")
		} else if strings.HasPrefix(title, "监听数据库") {
			ctx.Add("process", model.Info, title, fmt.Sprintf("%s(%s)", addr, l.proto),
				fmt.Sprintf("%s %s，%s", l.proto, addr, ownerText),
				"数据库类服务端口：确认仅对可信内网开放，并核对业务基线")
		}
		if l.ip == "0.0.0.0" || l.ip == "::" {
			publicPorts = append(publicPorts, fmt.Sprintf("%d/%s", l.port, l.proto))
		}
	}
	if len(listeners) > 0 {
		ctx.Add("process", model.Info, "监听端口清单",
			"/proc/net/{tcp,tcp6,udp,udp6}",
			fmt.Sprintf("共 %d 个监听套接字，对外监听: %s", len(listeners), strings.Join(publicPorts, ", ")),
			"核对端口与业务基线，关闭非必要对外监听")
	}
	ctx.Note("process", fmt.Sprintf("进程: %d 个，监听套接字: %d 个", len(procs), len(listeners)))
}

type listener struct {
	proto string
	ip    string
	port  int
	inode string
}

func parseListeners(ctx *Context) []listener {
	root := ctx.Root
	var out []listener
	seen := map[string]bool{}
	files := []struct {
		path  string
		proto string
		udp   bool
	}{
		{"/proc/net/tcp", "tcp", false},
		{"/proc/net/tcp6", "tcp6", false},
		{"/proc/net/udp", "udp", true},
		{"/proc/net/udp6", "udp6", true},
	}
	for _, f := range files {
		lines, err := root.ReadLines(f.path)
		if err != nil {
			continue
		}
		for i, line := range lines {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			state := strings.ToUpper(fields[3])
			isListen := state == "0A"
			if f.udp && state != "0A" && state != "07" {
				continue
			}
			if !f.udp && !isListen {
				continue
			}
			ip, port, ok := decodeProcAddr(fields[1])
			if !ok {
				continue
			}
			inode := fields[9]
			key := fmt.Sprintf("%s|%s|%d|%s", f.proto, ip, port, inode)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, listener{proto: f.proto, ip: ip, port: port, inode: inode})
		}
	}
	return out
}

// decodeProcAddr 解析 /proc/net/* 中的 "0100007F:1F90" 或 IPv6 地址。
func decodeProcAddr(s string) (string, int, bool) {
	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return "", 0, false
	}
	hexIP, hexPort := s[:idx], s[idx+1:]
	port64, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return "", 0, false
	}
	port := int(port64)
	if len(hexIP) == 8 {
		b, err := hex.DecodeString(hexIP)
		if err != nil || len(b) != 4 {
			return "", 0, false
		}
		// 小端序
		ip := net.IPv4(b[3], b[2], b[1], b[0]).String()
		return ip, port, true
	}
	if len(hexIP) == 32 {
		b, err := hex.DecodeString(hexIP)
		if err != nil || len(b) != 16 {
			return "", 0, false
		}
		// 每 4 字节一组按小端序还原
		ip := make(net.IP, 16)
		for g := 0; g < 4; g++ {
			ip[g*4+0] = b[g*4+3]
			ip[g*4+1] = b[g*4+2]
			ip[g*4+2] = b[g*4+1]
			ip[g*4+3] = b[g*4+0]
		}
		return ip.String(), port, true
	}
	return "", 0, false
}

func containsPort(ports []int, p int) bool {
	for _, v := range ports {
		if v == p {
			return true
		}
	}
	return false
}

// ownerProcName 从 "pid=123(redis-server)" 中提取进程名。
func ownerProcName(owner string) string {
	start := strings.Index(owner, "(")
	end := strings.LastIndex(owner, ")")
	if start >= 0 && end > start {
		return owner[start+1 : end]
	}
	return ""
}

var _ = filepath.Base
