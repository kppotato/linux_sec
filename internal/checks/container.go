package checks

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/containers"
	"mtime.com/linux_Sentinel_Sec/internal/model"
	"mtime.com/linux_Sentinel_Sec/internal/sysinfo"
)

func init() {
	Register(Check{
		Name:   "container",
		Prefix: "CON",
		Title:  "容器巡检（宿主机侧发现容器：特权/socket/挂载/网络连接/凭据；兼容容器内自检）",
		Run:    runContainerCheck,
	})
}

// 敏感环境变量关键字。
var sensitiveEnvKeys = []string{"password", "passwd", "secret", "token", "api_key", "apikey", "access_key", "private_key", "credential", "auth"}

// 疑似反弹 Shell 的进程名。
var shellProcNames = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "dash": true, "nc": true, "ncat": true, "netcat": true,
	"socat": true, "python": true, "python3": true, "perl": true, "php": true, "ruby": true,
}

// 常见矿池/后门端口（与配置 suspicious_ports 合并使用）。
var extraSuspiciousPorts = []int{3333, 4444, 14444, 4445, 5555, 7777, 1337, 31337, 6667, 9001, 12345, 4455}

func runContainerCheck(ctx *Context) {
	root := ctx.Root
	if isSelfInContainer(root) {
		runSelfContainerCheck(ctx)
		return
	}
	// 宿主机模式（物理机 / 虚拟机）：从外部巡检本机容器，容器内无需安装 Agent。
	cs := containers.Discover(root, containers.Options{})
	if len(cs) == 0 {
		ctx.Note("container", "宿主机未发现运行中的容器（容器内无需安装 Agent，由宿主机 Agent 统一巡检）")
		return
	}
	auditHostContainers(ctx, cs)
}

func isSelfInContainer(root interface{ Exists(string) bool }) bool {
	if root.Exists("/.dockerenv") || root.Exists("/run/.containerenv") {
		return true
	}
	return false
}

// ---------------- 宿主机侧容器巡检 ----------------

func auditHostContainers(ctx *Context, cs []model.ContainerInfo) {
	// 1. 容器清单（提示级）。
	var names []string
	runtimeCount := map[string]int{}
	running := 0
	for _, c := range cs {
		if c.Running {
			running++
		}
		runtimeCount[c.Runtime]++
		desc := fmt.Sprintf("%s[%s", c.Name, c.Runtime)
		if c.Image != "" {
			desc += ", " + c.Image
		}
		desc += "]"
		names = append(names, desc)
	}
	ctx.Add("container", model.Info, fmt.Sprintf("宿主机发现 %d 个容器（运行中 %d 个）", len(cs), running),
		"宿主机容器清单", strings.Join(names, ", "),
		"容器由宿主机 Agent 从 /proc 与只读 Docker API 发现，容器内无需安装 Agent")

	for _, c := range cs {
		auditOneContainer(ctx, c)
	}
	ctx.Note("container", fmt.Sprintf("宿主机容器: 共 %d 个（运行中 %d），运行时分布 %v", len(cs), running, runtimeCount))
}

func auditOneContainer(ctx *Context, c model.ContainerInfo) {
	target := fmt.Sprintf("container %s (%s, pid=%d)", c.Name, c.ShortID, c.InitPID)
	if c.Image != "" {
		target += " image=" + c.Image
	}
	if !c.Running {
		// 已停止容器只做轻量提示，不展开检查。
		return
	}

	// 1. 特权容器。
	if c.Privileged {
		ctx.AddMITRE("container", model.Critical, "容器以特权模式运行（CapEff 全量能力）", target,
			"CapEff="+c.CapEff+"，包含 CAP_SYS_ADMIN 等全部能力",
			"移除 privileged / --privileged，按最小权限 drop 不需要的 capabilities，并启用 seccomp/AppArmor", "T1611")
	}

	// 2. 挂载容器运行时 socket。
	for _, m := range c.Mounts {
		if strings.Contains(m.Dest, "docker.sock") || strings.Contains(m.Source, "docker.sock") ||
			strings.Contains(m.Dest, "containerd.sock") || strings.Contains(m.Dest, "crio.sock") || strings.Contains(m.Dest, "podman.sock") {
			ctx.AddMITRE("container", model.Critical, "容器挂载了容器运行时 socket（可逃逸控制宿主机）", target,
				fmt.Sprintf("source=%s -> dest=%s", m.Source, m.Dest),
				"移除该 socket 挂载；确需管理能力时改用受限 API/独立管理通道，并轮换宿主机凭据", "T1611")
		}
	}

	// 3. 共享宿主机命名空间。
	if c.HostNetwork {
		ctx.AddMITRE("container", model.Medium, "容器共享宿主机网络命名空间（host network）", target,
			"容器与宿主机处于同一网络命名空间，端口与连接直接暴露在宿主机网络栈",
			"如无性能/网络特殊需求，改用 bridge/CNI 网络并显式映射所需端口", "T1611")
	}
	if c.HostPID {
		ctx.AddMITRE("container", model.High, "容器共享宿主机 PID 命名空间（host PID）", target,
			"容器可查看/操作宿主机进程（/proc 可见全部宿主进程）",
			"移除 --pid=host / hostPID: true；确需调试时使用临时 Pod 并限制权限", "T1611")
	}
	if c.HostIPC {
		ctx.AddMITRE("container", model.Medium, "容器共享宿主机 IPC 命名空间", target,
			"hostIPC 允许访问宿主机共享内存/信号量",
			"移除 hostIPC 配置", "T1611")
	}

	// 4. 挂载检查：块设备 / 敏感宿主机路径。
	for _, m := range c.Mounts {
		fstype := strings.ToLower(m.FSType)
		if fstype == "ext4" || fstype == "xfs" || fstype == "btrfs" || fstype == "zfs" {
			ctx.AddMITRE("container", model.High, "容器挂载了宿主机文件系统/块设备", target,
				fmt.Sprintf("source=%s -> dest=%s fstype=%s read_only=%v", m.Source, m.Dest, m.FSType, m.ReadOnly),
				"移除非必要宿主机挂载；确需挂载时使用只读 + 最小目录，禁止 rw 挂载宿主机根分区", "T1611")
			continue
		}
		if isSensitiveHostPath(m.Source) {
			sev := model.Medium
			if !m.ReadOnly {
				sev = model.High
			}
			ctx.AddMITRE("container", sev, "容器挂载了敏感宿主机路径", target,
				fmt.Sprintf("source=%s -> dest=%s read_only=%v", m.Source, m.Dest, m.ReadOnly),
				"评估是否必须挂载；改为只读挂载并收敛到具体文件，避免整目录暴露", "T1611")
		}
	}

	// 5. 敏感环境变量（仅记录名称，值已脱敏）。
	if len(c.EnvKeys) > 0 {
		ctx.AddMITRE("container", model.Medium, "容器环境变量包含敏感凭据（"+strings.Join(c.EnvKeys, ", ")+"）", target,
			"敏感变量名: "+strings.Join(c.EnvKeys, ", ")+"（值未采集/已脱敏）",
			"改用 Secret/挂载文件或密钥管理服务注入，避免凭据出现在 env / docker inspect 中", "T1552.001")
	}

	// 6. 以 root 运行。
	if c.User == "root" || c.User == "" || c.User == "0" {
		ctx.AddMITRE("container", model.Low, "容器以 root 用户运行", target,
			"容器主进程 UID=0",
			"在 Dockerfile/K8s 中设置非 root 用户（USER / runAsNonRoot: true）", "T1611")
	}

	// 7. 网络连接巡检。
	auditContainerNetwork(ctx, c, target)
}

func isSensitiveHostPath(p string) bool {
	if p == "" || p == "/" || p == "none" {
		return false
	}
	for _, s := range []string{"/etc", "/root", "/var/lib/docker", "/var/lib/containerd", "/var/lib/kubelet", "/etc/kubernetes", "/home", "/var/run", "/run", "/boot", "/proc/sys"} {
		if p == s || strings.HasPrefix(p, s+"/") {
			return true
		}
	}
	return false
}

func auditContainerNetwork(ctx *Context, c model.ContainerInfo, target string) {
	// 7.1 监听端口。
	listening := []string{}
	for _, conn := range c.Connections {
		if conn.State == "LISTEN" || (strings.HasPrefix(conn.Proto, "udp") && conn.State == "UDP" && conn.RemotePort == 0) {
			addr := net.JoinHostPort(conn.LocalIP, strconv.Itoa(conn.LocalPort))
			listening = append(listening, fmt.Sprintf("%d/%s(%s)", conn.LocalPort, conn.Proto, conn.LocalIP))
			if isSuspiciousPort(ctx, conn.LocalPort) && conn.LocalIP != "127.0.0.1" && conn.LocalIP != "::1" {
				ctx.AddMITRE("container", model.Medium, fmt.Sprintf("容器监听敏感/可疑端口 %d", conn.LocalPort), target,
					fmt.Sprintf("%s %s 监听 %s", conn.Proto, conn.State, addr),
					"确认容器服务端口用途；对外发布端口应通过防火墙/安全组限制来源", "T1571")
			}
		}
	}

	// 7.2 已建立/正在发起的对外连接。
	established := []string{}
	reportedRemote := map[string]bool{}
	for _, conn := range c.Connections {
		if conn.State != "ESTABLISHED" && conn.State != "SYN_SENT" && conn.State != "CLOSE_WAIT" && conn.RemotePort == 0 {
			continue
		}
		if conn.RemoteIP == "" || conn.RemotePort == 0 {
			continue
		}
		remote := net.JoinHostPort(conn.RemoteIP, strconv.Itoa(conn.RemotePort))
		proc := conn.Process
		if proc == "" {
			proc = "?"
		}
		established = append(established, fmt.Sprintf("%s->%s(%s,%s)", conn.Proto, remote, conn.State, proc))
		key := remote + "|" + proc
		if reportedRemote[key] {
			continue
		}
		reportedRemote[key] = true

		// 反弹 Shell 特征：解释器/网络工具进程持有对外 ESTABLISHED 连接。
		if conn.State == "ESTABLISHED" && shellProcNames[strings.ToLower(proc)] {
			ctx.AddMITRE("container", model.Critical, fmt.Sprintf("容器内疑似反弹 Shell 外联（%s → %s）", proc, remote), target,
				fmt.Sprintf("%s 进程 %s(pid=%d) 持有到 %s 的 ESTABLISHED 连接", proc, proc, conn.PID, remote),
				"立即隔离容器并抓取进程/连接现场（ss -tnp、/proc/<pid>/cmdline），阻断远端 IP，排查镜像与启动命令", "T1059.004")
		} else if isSuspiciousPort(ctx, conn.RemotePort) {
			ctx.AddMITRE("container", model.High, fmt.Sprintf("容器存在可疑外联（%s → %s）", proc, remote), target,
				fmt.Sprintf("%s %s 进程 %s(pid=%d) 连接远端 %s", conn.State, conn.Proto, proc, conn.PID, remote),
				"确认该外联是否业务需要；矿池/IRC/常见后门端口需立即阻断并排查容器内进程与镜像", "T1071")
		}
	}

	// 7.3 连接概览（提示级）。
	if len(listening) > 0 || len(established) > 0 {
		ev := fmt.Sprintf("监听: %s；对外连接(%d): %s", orNone(strings.Join(listening, ", ")), len(established), sampleList(established, 8))
		ctx.Add("container", model.Info, "容器网络连接概览", target, ev,
			"核对容器连接是否符合业务预期；异常外联可结合宿主机防火墙与流量镜像进一步确认")
	}
}

func isSuspiciousPort(ctx *Context, port int) bool {
	// 数据库/缓存类业务端口（3306/6379/27017 等）属于正常业务连接，不算可疑外联。
	if sysinfo.KnownDBPorts[port] {
		return false
	}
	if containsPort(ctx.Cfg.SuspiciousPorts, port) {
		return true
	}
	return containsPort(extraSuspiciousPorts, port)
}

func orNone(s string) string {
	if s == "" {
		return "无"
	}
	return s
}

func sampleList(list []string, n int) string {
	if len(list) <= n {
		return strings.Join(list, ", ")
	}
	return strings.Join(list[:n], ", ") + fmt.Sprintf(" 等 %d 条", len(list))
}

// ---------------- 容器内自检模式（Agent 被直接装进容器时仍可用） ----------------

func runSelfContainerCheck(ctx *Context) {
	root := ctx.Root
	// ---------- 1. 特权容器 ----------
	if status, err := root.ReadString("/proc/self/status"); err == nil {
		for _, line := range strings.Split(status, "\n") {
			if strings.HasPrefix(line, "CapEff:") {
				v := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
				var n uint64
				fmt.Sscanf(v, "%x", &n)
				const fullMask = uint64(0x0000003fffffffff)
				if n != 0 && n&fullMask == fullMask {
					ctx.AddMITRE("container", model.Critical, "容器以特权模式运行（CapEff 全量能力）",
						"/proc/self/status", "CapEff="+v+"（包含 CAP_SYS_ADMIN 等全部能力）",
						"移除 privileged: true / --privileged，按最小权限 drop 不需要的 capabilities，并限制 seccomp/AppArmor", "T1611")
				}
			}
		}
	}

	// ---------- 2. 挂载 docker.sock / 容器运行时 socket ----------
	for _, sock := range []string{"/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock", "/var/run/crio/crio.sock", "/run/podman/podman.sock"} {
		if root.Exists(sock) {
			ctx.AddMITRE("container", model.Critical, "容器内挂载了容器运行时 socket（可逃逸控制宿主机）", sock,
				"检测到 "+sock+" 存在于容器命名空间内",
				"移除该 socket 挂载；确需管理能力时改用受限 API/独立管理通道，并轮换宿主机凭据", "T1611")
		}
	}

	// ---------- 3. 宿主机文件系统 / 敏感目录挂载 ----------
	checkMounts(ctx)

	// ---------- 4. 敏感环境变量 ----------
	seenEnv := map[string]bool{}
	for _, procFile := range []string{"/proc/1/environ", "/proc/self/environ"} {
		data, err := root.ReadString(procFile)
		if err != nil || data == "" {
			continue
		}
		for _, kv := range strings.Split(strings.TrimRight(data, "\x00"), "\x00") {
			idx := strings.Index(kv, "=")
			if idx <= 0 {
				continue
			}
			key, val := kv[:idx], kv[idx+1:]
			lower := strings.ToLower(key)
			hit := false
			for _, kw := range sensitiveEnvKeys {
				if strings.Contains(lower, kw) {
					hit = true
					break
				}
			}
			if !hit || val == "" {
				continue
			}
			if seenEnv[key] {
				continue
			}
			seenEnv[key] = true
			ctx.AddMITRE("container", model.Medium, "容器环境变量包含敏感凭据（"+key+"）", procFile,
				key+"=***（值已脱敏，长度 "+fmt.Sprint(len(val))+"）",
				"改用 Secret/挂载文件或密钥管理服务注入，避免凭据出现在 env / docker inspect 中", "T1552.001")
		}
	}

	// ---------- 5. Kubernetes ----------
	if root.Exists("/var/run/secrets/kubernetes.io/serviceaccount/token") {
		ns, _ := root.ReadString("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
		ctx.AddMITRE("container", model.Info, "容器挂载了 Kubernetes ServiceAccount Token",
			"/var/run/secrets/kubernetes.io/serviceaccount/token",
			"namespace="+strings.TrimSpace(ns)+"；若 Pod 不需要访问 API Server，建议 automountServiceAccountToken: false",
			"按最小权限配置 RBAC，禁止挂载 cluster-admin 权限的 ServiceAccount", "T1552.001")
	}
	if root.Exists("/var/lib/kubelet") || root.Exists("/etc/kubernetes") {
		ctx.AddMITRE("container", model.High, "容器内可见 Kubernetes 宿主机目录", "/var/lib/kubelet|/etc/kubernetes",
			"检测到 kubelet / k8s 配置目录被挂载进容器", "移除 hostPath 挂载；确需使用改用只读且最小范围挂载", "T1611")
	}

	// ---------- 6. 容器内 root 运行 ----------
	if status, err := root.ReadString("/proc/self/status"); err == nil {
		for _, line := range strings.Split(status, "\n") {
			if strings.HasPrefix(line, "Uid:") {
				fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
				if len(fields) > 0 && fields[0] == "0" {
					ctx.AddMITRE("container", model.Low, "容器以 root 用户运行", "/proc/self/status",
						"Uid: "+strings.Join(fields, " "),
						"在 Dockerfile/K8s 中设置非 root 用户（USER / runAsNonRoot: true）并设置 runAsUser", "T1611")
				}
			}
		}
	}
	ctx.Note("container", "容器内自检模式（Agent 运行在容器内）")
}

// checkMounts 解析 /proc/self/mountinfo，识别宿主机目录/块设备挂载。
func checkMounts(ctx *Context) {
	root := ctx.Root
	lines, err := root.ReadLines("/proc/self/mountinfo")
	if err != nil {
		return
	}
	sensitiveSources := []string{"/var/lib/docker", "/var/lib/containerd", "/var/lib/kubelet", "/etc/kubernetes", "/etc/shadow", "/etc/passwd", "/root", "/home", "/var/run", "/run"}
	for _, line := range lines {
		parts := strings.SplitN(line, " - ", 2)
		if len(parts) != 2 {
			continue
		}
		left := strings.Fields(parts[0])
		right := strings.Fields(parts[1])
		if len(left) < 6 || len(right) < 2 {
			continue
		}
		mountPoint := left[4]
		mountOpts := left[5]
		mountRoot := left[3] // bind mount 时表示宿主机上的源路径
		fstype := right[0]
		source := right[1]
		rw := strings.Contains(mountOpts, "rw")

		// 块设备 / 宿主机根文件系统挂载。
		if fstype == "ext4" || fstype == "xfs" || fstype == "btrfs" || fstype == "zfs" {
			ctx.AddMITRE("container", model.High, "容器内挂载了宿主机文件系统/块设备",
				mountPoint, fmt.Sprintf("source=%s fstype=%s options=%s", source, fstype, mountOpts),
				"移除非必要宿主机挂载；确需挂载时使用只读 + 最小目录，并禁止 rw 挂载宿主机根分区", "T1611")
			continue
		}
		// 敏感宿主机路径的 bind mount（mountinfo 第 4 字段为宿主机源路径）。
		srcPath := mountRoot
		if srcPath == "" || srcPath == "/" {
			srcPath = source
		}
		if srcPath != "none" && srcPath != "overlay" && srcPath != "tmpfs" && srcPath != "shm" && strings.HasPrefix(srcPath, "/") {
			for _, s := range sensitiveSources {
				if srcPath == s || strings.HasPrefix(srcPath, s+"/") {
					sev := model.Medium
					if rw && (s == "/var/lib/docker" || s == "/etc/kubernetes" || s == "/root" || s == "/var/lib/kubelet") {
						sev = model.High
					}
					ctx.AddMITRE("container", sev, "容器挂载了敏感宿主机路径",
						mountPoint, fmt.Sprintf("source=%s options=%s fstype=%s", srcPath, mountOpts, fstype),
						"评估是否必须挂载；改为只读挂载并收敛到具体文件，避免整目录暴露", "T1611")
					break
				}
			}
		}
	}
}

var _ = sort.Strings
