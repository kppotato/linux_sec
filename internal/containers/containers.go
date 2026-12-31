// Package containers 在宿主机（物理机/虚拟机）侧发现并巡检容器，
// 无需在容器内安装 Agent：通过 /proc/<pid>/cgroup 归组容器进程，
// 再读取容器进程的 net（网络连接）、mountinfo（挂载）、environ（环境变量）、
// status（能力/用户）以及 cgroup 资源统计；本机存在 Docker socket 时额外用
// Docker Engine API 补齐镜像、名称、特权、端口映射等信息。
package containers

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 采集上限：保证单次巡检开销有确定上界，不随容器内进程/fd 数量失控。
const (
	maxContainers         = 200  // 单机最多巡检的容器数
	maxFDPerProc          = 512  // 单进程最多解析的 fd 符号链接数
	maxFDPerContainer     = 2048 // 单容器（所有进程合计）最多解析的 fd 符号链接数
	maxConnsPerContainer  = 200  // 单容器最多保留的连接数
	maxMountsPerContainer = 30   // 单容器最多保留的挂载点
)

var (
	reDockerID = regexp.MustCompile(`docker[-/]([0-9a-f]{64})`)
	reCriID    = regexp.MustCompile(`(?:cri-containerd|crio|libpod)[-:]([0-9a-f]{64})`)
	reHex64    = regexp.MustCompile(`([0-9a-f]{64})`)
	rePodUID   = regexp.MustCompile(`pod([0-9a-f][0-9a-f_-]{7,})`)
)

// 敏感环境变量关键字（与 checks 包保持一致）。
var sensitiveEnvKeys = []string{"password", "passwd", "secret", "token", "api_key", "apikey", "access_key", "private_key", "credential", "auth"}

// Options 发现选项。
type Options struct {
	DisableDockerAPI bool
}

// ResolveCgroup 导出 cgroup 解析（供 behavior 等包做容器归属，避免重复实现）。
func ResolveCgroup(cg string) (id, runtime string, k8s bool, pod string) {
	return classifyCgroup(cg)
}

// MakeContainerKey 生成容器逻辑身份键（runtime|pod|name），不含实例 ID、IP、PID。
// name 若看起来是 12 位十六进制短 ID（Docker 默认 hostname），不纳入 key，避免重建后变化。
func MakeContainerKey(runtime, pod, name string) string {
	parts := make([]string, 0, 3)
	if runtime != "" {
		parts = append(parts, runtime)
	}
	if pod != "" {
		parts = append(parts, pod)
	}
	if name != "" && !looksLikeContainerID(name) {
		parts = append(parts, name)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "|")
}

// MakeContainerInstanceKey 生成容器运行实例身份（runtime|pod|id），与逻辑 Key 分离。
// 容器重建后逻辑 Key 可能相同，但实例 ID 或 Pod UID 变化会产生不同的 InstanceKey，
// 用于阻止 Incident 跨实例合并；信息不足时返回空字符串，不得伪造实例身份。
func MakeContainerInstanceKey(runtime, pod, id string) string {
	parts := make([]string, 0, 3)
	if runtime != "" {
		parts = append(parts, runtime)
	}
	if pod != "" {
		parts = append(parts, pod)
	}
	if id != "" {
		parts = append(parts, id)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "|")
}

func looksLikeContainerID(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	if len(s) == 12 || len(s) == 64 {
		for _, r := range s {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
				return false
			}
		}
		return true
	}
	return false
}

// ResolveContainer 读取 /proc/<pid>/cgroup 解析进程所属容器；非容器进程返回 nil。
// 不依赖 Docker API，容器名缺失时以短 ID 兜底（Key 仍按 runtime|pod 生成）。
func ResolveContainer(root *fsutil.Root, pid int) *model.ContainerRef {
	if root == nil || pid <= 0 {
		return nil
	}
	base := "/proc/" + strconv.Itoa(pid)
	cg, err := root.ReadString(base + "/cgroup")
	if err != nil || cg == "" {
		return nil
	}
	return ResolveContainerFromCgroup(root, pid, cg)
}

// ResolveContainerFromCgroup 复用已读取的 cgroup 内容解析容器归属，
// 避免同一容器的每个进程重复读取 cgroup 与 root/etc/hostname。
func ResolveContainerFromCgroup(root *fsutil.Root, pid int, cg string) *model.ContainerRef {
	if root == nil || pid <= 0 || cg == "" {
		return nil
	}
	base := "/proc/" + strconv.Itoa(pid)
	id, runtime, _, pod := classifyCgroup(cg)
	if id == "" {
		return nil
	}
	ref := &model.ContainerRef{
		ID:      id,
		Runtime: runtime,
		Pod:     pod,
	}
	if len(id) >= 12 {
		ref.ShortID = id[:12]
	}
	name := ""
	if h, err := root.ReadString(base + "/root/etc/hostname"); err == nil {
		name = strings.TrimSpace(h)
	}
	if name == "" {
		name = ref.ShortID
	}
	ref.Name = name
	ref.Key = MakeContainerKey(runtime, pod, name)
	ref.InstanceKey = MakeContainerInstanceKey(runtime, pod, id)
	return ref
}

// Discover 发现宿主机上的容器（含连接、挂载、资源占用）。非容器宿主机返回空。
func Discover(root *fsutil.Root, opt Options) []model.ContainerInfo {
	list := discoverFromProc(root)
	if root.IsLive() && !opt.DisableDockerAPI {
		if dockers, err := inspectDocker(root); err == nil {
			list = mergeDocker(list, dockers)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Runtime != list[j].Runtime {
			return list[i].Runtime < list[j].Runtime
		}
		return list[i].Name < list[j].Name
	})
	return list
}

type containerAcc struct {
	id      string
	runtime string
	k8s     bool
	pod     string
	pids    []int
}

func discoverFromProc(root *fsutil.Root) []model.ContainerInfo {
	entries, err := root.ReadDir("/proc")
	if err != nil {
		return nil
	}
	groups := map[string]*containerAcc{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		cg, err := root.ReadString("/proc/" + e.Name() + "/cgroup")
		if err != nil {
			continue
		}
		id, runtime, k8s, pod := classifyCgroup(cg)
		if id == "" {
			continue
		}
		acc := groups[id]
		if acc == nil {
			acc = &containerAcc{id: id, runtime: runtime, k8s: k8s, pod: pod}
			groups[id] = acc
		}
		acc.pids = append(acc.pids, pid)
	}

	var out []model.ContainerInfo
	// 宿主机命名空间链接只需读一次（每容器 3 次 readlink → 共 3 次）。
	hostNS := hostNamespaces(root)
	for _, acc := range groups {
		if len(out) >= maxContainers { // 单机容器数量上限，避免极端场景拖慢采集
			break
		}
		sort.Ints(acc.pids)
		ci := model.ContainerInfo{
			ID:         acc.id,
			ShortID:    acc.id[:12],
			Runtime:    acc.runtime,
			Kubernetes: acc.k8s,
			Pod:        acc.pod,
			PIDs:       acc.pids,
			InitPID:    acc.pids[0],
			Running:    true,
			Source:     "proc",
		}
		enrichFromProc(root, &ci, hostNS)
		out = append(out, ci)
	}
	return out
}

type nsLinks struct{ net, pid, ipc string }

// hostNamespaces 读取 PID 1 的网络/PID/IPC 命名空间标识，用于判断容器是否共享宿主机命名空间。
func hostNamespaces(root *fsutil.Root) nsLinks {
	var ns nsLinks
	ns.net, _ = os.Readlink(root.Path("/proc/1/ns/net"))
	ns.pid, _ = os.Readlink(root.Path("/proc/1/ns/pid"))
	ns.ipc, _ = os.Readlink(root.Path("/proc/1/ns/ipc"))
	return ns
}

// classifyCgroup 从 cgroup 路径提取容器 ID、运行时类型、K8s Pod。
func classifyCgroup(cg string) (id, runtime string, k8s bool, pod string) {
	line := ""
	for _, l := range strings.Split(cg, "\n") {
		if strings.TrimSpace(l) != "" {
			line = l
			break
		}
	}
	if line == "" {
		return
	}
	switch {
	case strings.Contains(line, "kubepods"):
		k8s = true
		switch {
		case strings.Contains(line, "cri-containerd") || strings.Contains(line, "containerd"):
			runtime = "containerd"
		case strings.Contains(line, "crio"):
			runtime = "cri-o"
		default:
			runtime = "containerd"
		}
		if m := reCriID.FindStringSubmatch(line); len(m) > 1 {
			id = m[1]
		} else if m := reHex64.FindStringSubmatch(line); len(m) > 1 {
			id = m[1]
		}
		if m := rePodUID.FindStringSubmatch(line); len(m) > 1 {
			pod = "pod-" + m[1]
		}
		return
	case strings.Contains(line, "docker"):
		runtime = "docker"
		if m := reDockerID.FindStringSubmatch(line); len(m) > 1 {
			id = m[1]
		} else if m := reHex64.FindStringSubmatch(line); len(m) > 1 {
			id = m[1]
		}
		return
	case strings.Contains(line, "crio"):
		runtime = "cri-o"
	case strings.Contains(line, "libpod"):
		runtime = "podman"
	case strings.Contains(line, "containerd"):
		runtime = "containerd"
	default:
		return
	}
	if m := reCriID.FindStringSubmatch(line); len(m) > 1 {
		id = m[1]
	} else if m := reHex64.FindStringSubmatch(line); len(m) > 1 {
		id = m[1]
	}
	return
}

func enrichFromProc(root *fsutil.Root, ci *model.ContainerInfo, hostNS nsLinks) {
	pidDir := "/proc/" + strconv.Itoa(ci.InitPID)

	// 进程名（无 Docker API 时的容器名兜底）。
	comm, _ := root.ReadString(pidDir + "/comm")
	ci.Name = strings.TrimSpace(comm)
	if ci.Name == "" {
		ci.Name = ci.ShortID
	}

	// 容器内 hostname。
	if h, err := root.ReadString(pidDir + "/root/etc/hostname"); err == nil {
		ci.Hostname = strings.TrimSpace(h)
	}

	// 能力与运行用户。
	if status, err := root.ReadString(pidDir + "/status"); err == nil {
		for _, line := range strings.Split(status, "\n") {
			switch {
			case strings.HasPrefix(line, "CapEff:"):
				ci.CapEff = strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
				var n uint64
				if _, err := fmt.Sscanf(ci.CapEff, "%x", &n); err == nil {
					const fullMask = uint64(0x0000003fffffffff)
					if n != 0 && n&fullMask == fullMask {
						ci.Privileged = true
					}
				}
			case strings.HasPrefix(line, "Uid:"):
				fs := strings.Fields(strings.TrimPrefix(line, "Uid:"))
				if len(fs) > 0 {
					if fs[0] == "0" {
						ci.User = "root"
					} else {
						ci.User = "uid=" + fs[0]
					}
				}
			}
		}
	}

	// 命名空间共享判定（host 网络 / PID / IPC）。
	if hostNS.net != "" {
		if cNet, _ := os.Readlink(root.Path(pidDir + "/ns/net")); cNet == hostNS.net {
			ci.HostNetwork = true
		}
	}
	if hostNS.pid != "" {
		if cPID, _ := os.Readlink(root.Path(pidDir + "/ns/pid")); cPID == hostNS.pid {
			ci.HostPID = true
		}
	}
	if hostNS.ipc != "" {
		if cIPC, _ := os.Readlink(root.Path(pidDir + "/ns/ipc")); cIPC == hostNS.ipc {
			ci.HostIPC = true
		}
	}

	// 挂载点。
	if lines, err := root.ReadLines(pidDir + "/mountinfo"); err == nil {
		ci.Mounts = parseMountinfo(lines)
	}

	// 敏感环境变量名（不保存值）。
	if env, err := root.ReadString(pidDir + "/environ"); err == nil && env != "" {
		seen := map[string]bool{}
		for _, kv := range strings.Split(strings.TrimRight(env, "\x00"), "\x00") {
			idx := strings.Index(kv, "=")
			if idx <= 0 {
				continue
			}
			key := kv[:idx]
			lower := strings.ToLower(key)
			for _, kw := range sensitiveEnvKeys {
				if strings.Contains(lower, kw) {
					if !seen[key] {
						seen[key] = true
						ci.EnvKeys = append(ci.EnvKeys, key)
					}
					break
				}
			}
		}
		sort.Strings(ci.EnvKeys)
	}

	// 网络连接（读取容器网络命名空间的 socket 表）。
	ci.Connections, ci.Ports = collectConnections(root, ci)

	// cgroup 资源占用。
	enrichCgroupStats(root, ci)
}

// parseMountinfo 提取有安全意义的挂载（bind mount、块设备、docker.sock 等）。
func parseMountinfo(lines []string) []model.MountInfo {
	var out []model.MountInfo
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
		mountRoot := left[3]
		dest := left[4]
		opts := left[5]
		fstype := right[0]
		source := right[1]
		if fstype == "overlay" || fstype == "proc" || fstype == "sysfs" || fstype == "devpts" || fstype == "cgroup2" || fstype == "mqueue" {
			continue
		}
		src := mountRoot
		if src == "" || src == "/" {
			src = source
		}
		interesting := mountRoot != "/" || strings.HasPrefix(source, "/dev/") || strings.Contains(dest, "docker.sock") ||
			strings.HasPrefix(dest, "/host") || strings.HasPrefix(dest, "/etc/") || strings.HasPrefix(dest, "/root") || strings.HasPrefix(dest, "/var/run")
		if !interesting {
			continue
		}
		out = append(out, model.MountInfo{
			Source:   src,
			Dest:     dest,
			FSType:   fstype,
			ReadOnly: !strings.Contains(opts, "rw"),
		})
		if len(out) >= maxMountsPerContainer {
			break
		}
	}
	return out
}

// collectConnections 解析 /proc/<pid>/net/{tcp,tcp6,udp,udp6}，并映射到容器内进程。
func collectConnections(root *fsutil.Root, ci *model.ContainerInfo) ([]model.ConnInfo, []int) {
	pidDir := "/proc/" + strconv.Itoa(ci.InitPID)

	// socket inode -> pid/进程名（容器进程 fd）。
	inodeOwner := map[string]string{}
	inodePID := map[string]int{}
	budget := maxFDPerContainer // 整个容器共享的 fd 解析预算
	for _, pid := range ci.PIDs {
		if budget <= 0 {
			break
		}
		base := "/proc/" + strconv.Itoa(pid)
		fds, err := root.ReadDir(base + "/fd")
		if err != nil {
			continue
		}
		// 每个进程最多读取 512 个 fd，单容器合计不超过 2048 个，控制采集开销。
		for i, fd := range fds {
			if i >= maxFDPerProc || budget <= 0 {
				break
			}
			budget--
			if link, err := os.Readlink(root.Path(base + "/fd/" + fd.Name())); err == nil {
				if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
					inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
					if _, exists := inodeOwner[inode]; !exists {
						comm, _ := root.ReadString(base + "/comm")
						inodeOwner[inode] = strings.TrimSpace(comm)
						inodePID[inode] = pid
					}
				}
			}
		}
	}

	files := []struct {
		path  string
		proto string
		udp   bool
	}{
		{pidDir + "/net/tcp", "tcp", false},
		{pidDir + "/net/tcp6", "tcp6", false},
		{pidDir + "/net/udp", "udp", true},
		{pidDir + "/net/udp6", "udp6", true},
	}
	var conns []model.ConnInfo
	portSet := map[int]bool{}
	seen := map[string]bool{}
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
			localIP, localPort, ok := decodeAddr(fields[1])
			if !ok {
				continue
			}
			remoteIP, remotePort, _ := decodeAddr(fields[2])
			inode := fields[9]

			var c model.ConnInfo
			c.Proto = f.proto
			c.LocalIP = localIP
			c.LocalPort = localPort
			c.PID = inodePID[inode]
			c.Process = inodeOwner[inode]

			if f.udp {
				if remotePort == 0 {
					// 未连接的 UDP 监听套接字
					c.State = "UDP"
				} else {
					c.State = "UDP"
					c.RemoteIP = remoteIP
					c.RemotePort = remotePort
				}
			} else {
				switch state {
				case "0A":
					c.State = "LISTEN"
					portSet[localPort] = true
				case "01":
					c.State = "ESTABLISHED"
					c.RemoteIP = remoteIP
					c.RemotePort = remotePort
				case "02":
					c.State = "SYN_SENT"
					c.RemoteIP = remoteIP
					c.RemotePort = remotePort
				case "08":
					c.State = "CLOSE_WAIT"
					c.RemoteIP = remoteIP
					c.RemotePort = remotePort
				default:
					continue
				}
			}
			key := c.Proto + "|" + c.State + "|" + c.LocalIP + ":" + strconv.Itoa(c.LocalPort) + "|" + c.RemoteIP + ":" + strconv.Itoa(c.RemotePort) + "|" + strconv.Itoa(c.PID)
			if seen[key] {
				continue
			}
			seen[key] = true
			conns = append(conns, c)
		}
	}
	ports := make([]int, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	sort.Slice(conns, func(i, j int) bool {
		if conns[i].State != conns[j].State {
			return conns[i].State < conns[j].State
		}
		if conns[i].Proto != conns[j].Proto {
			return conns[i].Proto < conns[j].Proto
		}
		return conns[i].LocalPort < conns[j].LocalPort
	})
	if len(conns) > maxConnsPerContainer {
		conns = conns[:maxConnsPerContainer]
	}
	return conns, ports
}

// enrichCgroupStats 读取 cgroup v2 的 memory.current / memory.max / cpu.stat。
func enrichCgroupStats(root *fsutil.Root, ci *model.ContainerInfo) {
	cg, err := root.ReadString("/proc/" + strconv.Itoa(ci.InitPID) + "/cgroup")
	if err != nil {
		return
	}
	path := ""
	for _, l := range strings.Split(cg, "\n") {
		parts := strings.SplitN(l, ":", 3)
		if len(parts) == 3 && parts[0] == "0" && parts[1] == "" {
			path = strings.TrimSpace(parts[2])
			break
		}
	}
	if path == "" || path == "/" {
		return
	}
	base := "/sys/fs/cgroup" + path
	if v, err := root.ReadString(base + "/memory.current"); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			ci.MemUsedMB = n / (1 << 20)
		}
	}
	if v, err := root.ReadString(base + "/memory.max"); err == nil {
		v = strings.TrimSpace(v)
		if v != "max" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				ci.MemLimitMB = n / (1 << 20)
			}
		}
	}
	if v, err := root.ReadString(base + "/cpu.stat"); err == nil {
		for _, line := range strings.Split(v, "\n") {
			if strings.HasPrefix(line, "usage_usec ") {
				if n, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "usage_usec ")), 10, 64); err == nil {
					ci.CPUUsageSec = float64(n) / 1e6
				}
			}
		}
	}
}

// decodeAddr 解析 /proc/net/* 中的地址（IPv4 小端 8 hex / IPv6 32 hex）。
func decodeAddr(s string) (string, int, bool) {
	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return "", 0, false
	}
	hexIP, hexPort := s[:idx], s[idx+1:]
	p, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return "", 0, false
	}
	port := int(p)
	switch len(hexIP) {
	case 8:
		b, err := hex.DecodeString(hexIP)
		if err != nil || len(b) != 4 {
			return "", 0, false
		}
		return net.IPv4(b[3], b[2], b[1], b[0]).String(), port, true
	case 32:
		b, err := hex.DecodeString(hexIP)
		if err != nil || len(b) != 16 {
			return "", 0, false
		}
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

func fmtSscanfHex(s string, out *uint64) (int, error) {
	return fmt.Sscanf(s, "%x", out)
}

var _ = filepath.Base
