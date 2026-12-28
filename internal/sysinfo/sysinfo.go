// Package sysinfo 采集主机/容器/虚拟机基础信息与运行时类型判定。
package sysinfo

import (
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

var hexIDRe = regexp.MustCompile(`[0-9a-f]{64}`)

// Collect 采集系统基础信息（支持真实根与离线根）。
func Collect(root *fsutil.Root, agentVersion string) model.SystemInfo {
	info := model.SystemInfo{
		Hostname:     hostname(root),
		OS:           osRelease(root),
		Kernel:       strings.TrimSpace(readString(root, "/proc/sys/kernel/osrelease")),
		Arch:         runtime.GOARCH,
		CPUCount:     cpuCount(root),
		MemTotalMB:   memTotalMB(root),
		MemUsedMB:    memUsedMB(root),
		Load1:        load1(root),
		UptimeSec:    uptime(root),
		IPs:          localIPs(),
		MachineID:    machineID(root),
		AgentVersion: agentVersion,
	}
	info.DiskTotalGB, info.DiskUsedGB = diskUsage()
	if info.UptimeSec > 0 {
		info.BootTime = nowAdd(-info.UptimeSec)
	}
	info.Roles = DetectRoles(root)
	return info
}

// DetectRuntime 判定容器 / 虚拟机 / 物理机。
func DetectRuntime(root *fsutil.Root) model.RuntimeInfo {
	rt := model.RuntimeInfo{Type: "unknown"}

	// ---------- 容器特征 ----------
	cgroup := readString(root, "/proc/1/cgroup") + "\n" + readString(root, "/proc/self/cgroup")
	hasDockerEnv := root.Exists("/.dockerenv")
	hasContainerEnv := root.Exists("/run/.containerenv")
	isContainer := hasDockerEnv || hasContainerEnv ||
		strings.Contains(cgroup, "docker") || strings.Contains(cgroup, "kubepods") ||
		strings.Contains(cgroup, "containerd") || strings.Contains(cgroup, "crio") ||
		strings.Contains(cgroup, "libpod") || strings.Contains(cgroup, "lxc")
	if !isContainer && root.Exists("/proc/1/environ") {
		// 兜底：容器内通常存在 HOSTNAME=<短ID> 且无 systemd
		env, _ := root.ReadString("/proc/1/environ")
		if strings.Contains(env, "container=") || strings.Contains(env, "KUBERNETES_SERVICE_HOST=") {
			isContainer = true
		}
	}

	if isContainer {
		rt.Type = "container"
		switch {
		case strings.Contains(cgroup, "kubepods") || root.Exists("/var/run/secrets/kubernetes.io/serviceaccount"):
			rt.ContainerRuntime = "kubernetes"
			rt.Kubernetes = true
		case hasDockerEnv || strings.Contains(cgroup, "docker"):
			rt.ContainerRuntime = "docker"
		case strings.Contains(cgroup, "crio"):
			rt.ContainerRuntime = "cri-o"
		case strings.Contains(cgroup, "libpod"):
			rt.ContainerRuntime = "podman"
		case strings.Contains(cgroup, "lxc"):
			rt.ContainerRuntime = "lxc"
		default:
			rt.ContainerRuntime = "containerd"
		}
		rt.Virt = rt.ContainerRuntime
		if id := hexIDRe.FindString(cgroup); id != "" {
			rt.ContainerID = id[:12]
		} else if h, err := os.Hostname(); err == nil && hexIDRe.MatchString(h+"000000000000000000000000000000000000000000000000000000000000") {
			// 容器默认 hostname 通常是 12 位短 ID
			if len(h) == 12 {
				rt.ContainerID = h
			}
		}
		rt.Privileged = isPrivileged(root)
		// K8s 命名空间 / Pod 从 cgroup 路径或环境变量提取。
		if rt.Kubernetes {
			rt.Namespace, rt.Pod = k8sMeta(root, cgroup)
		}
		return rt
	}

	// ---------- 虚拟化特征 ----------
	virt := detectVirt(root)
	if virt != "" {
		rt.Type = "vm"
		rt.Virt = virt
		return rt
	}
	// 能读到 /proc 或 /sys 才敢判定为物理机，否则未知（离线根目录）。
	if root.Exists("/proc/cpuinfo") || root.Exists("/sys/class/dmi") {
		rt.Type = "physical"
	}
	return rt
}

func detectVirt(root *fsutil.Root) string {
	probe := strings.ToLower(
		readString(root, "/sys/class/dmi/id/product_name") + " " +
			readString(root, "/sys/class/dmi/id/sys_vendor") + " " +
			readString(root, "/sys/class/dmi/id/board_vendor") + " " +
			readString(root, "/sys/hypervisor/type"))
	table := []struct {
		kw   string
		name string
	}{
		{"kvm", "kvm"}, {"qemu", "qemu"}, {"standard pc", "kvm"}, {"q35", "kvm"}, {"ich9", "kvm"},
		{"vmware", "vmware"}, {"virtualbox", "virtualbox"},
		{"innotek", "virtualbox"}, {"xen", "xen"}, {"hyper-v", "hyperv"}, {"microsoft corporation", "hyperv"},
		{"openstack", "openstack"}, {"bochs", "bochs"}, {"parallels", "parallels"},
		{"amazon ec2", "aws-ec2"}, {"google compute", "gcp"}, {"alibaba", "alibaba-cloud"},
		{"tencent", "tencent-cloud"}, {"kubevirt", "kubevirt"}, {"bhyve", "bhyve"},
	}
	for _, t := range table {
		if strings.Contains(probe, t.kw) {
			return t.name
		}
	}
	// CPU hypervisor 标志位。
	if cpuinfo, err := root.ReadString("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(cpuinfo, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "flags") {
				for _, f := range strings.Fields(line) {
					if f == "hypervisor" {
						return "hypervisor"
					}
				}
			}
		}
	}
	if root.Exists("/proc/xen") {
		return "xen"
	}
	return ""
}

func isPrivileged(root *fsutil.Root) bool {
	status := readString(root, "/proc/self/status")
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			v := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			n, err := strconv.ParseUint(v, 16, 64)
			if err != nil {
				return false
			}
			// CAP_CHOWN(0) ~ CAP_BPF(39)/CAP_PERFMON 全满视为特权容器。
			const fullMask = uint64(0x0000003fffffffff) // bits 0..37
			return n != 0 && n&fullMask == fullMask
		}
	}
	return false
}

func k8sMeta(root *fsutil.Root, cgroup string) (namespace, pod string) {
	env := readString(root, "/proc/1/environ")
	for _, kv := range strings.Split(env, "\x00") {
		if strings.HasPrefix(kv, "POD_NAMESPACE=") {
			namespace = strings.TrimPrefix(kv, "POD_NAMESPACE=")
		}
		if strings.HasPrefix(kv, "POD_NAME=") {
			pod = strings.TrimPrefix(kv, "POD_NAME=")
		}
	}
	// 从 cgroup 路径 kubepods.slice/...pod<uid> 粗略提取。
	if pod == "" {
		if m := regexp.MustCompile(`pod([0-9a-f_\-]{8,})`).FindStringSubmatch(cgroup); len(m) > 1 {
			pod = "pod-" + m[1]
		}
	}
	return
}

func hostname(root *fsutil.Root) string {
	if h := strings.TrimSpace(readString(root, "/etc/hostname")); h != "" {
		return h
	}
	if h, err := os.Hostname(); err == nil {
		return h
	}
	return "unknown"
}

func osRelease(root *fsutil.Root) string {
	content := readString(root, "/etc/os-release")
	for _, l := range strings.Split(content, "\n") {
		if strings.HasPrefix(l, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), `"'`)
		}
	}
	return ""
}

func cpuCount(root *fsutil.Root) int {
	if n := runtime.NumCPU(); n > 0 {
		return n
	}
	return 0
}

func memTotalMB(root *fsutil.Root) int64 {
	kb := meminfoKB(root, "MemTotal:")
	return kb / 1024
}

func memUsedMB(root *fsutil.Root) int64 {
	total := meminfoKB(root, "MemTotal:")
	avail := meminfoKB(root, "MemAvailable:")
	if total == 0 {
		return 0
	}
	if avail == 0 {
		free := meminfoKB(root, "MemFree:")
		buffers := meminfoKB(root, "Buffers:")
		cached := meminfoKB(root, "Cached:")
		avail = free + buffers + cached
	}
	if avail > total {
		avail = total
	}
	return (total - avail) / 1024
}

func meminfoKB(root *fsutil.Root, key string) int64 {
	content := readString(root, "/proc/meminfo")
	for _, l := range strings.Split(content, "\n") {
		if strings.HasPrefix(l, key) {
			fields := strings.Fields(l)
			if len(fields) >= 2 {
				n, _ := strconv.ParseInt(fields[1], 10, 64)
				return n
			}
		}
	}
	return 0
}

func load1(root *fsutil.Root) float64 {
	fields := strings.Fields(readString(root, "/proc/loadavg"))
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fields[0], 64)
	return v
}

func uptime(root *fsutil.Root) int64 {
	fields := strings.Fields(readString(root, "/proc/uptime"))
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fields[0], 64)
	return int64(v)
}

func machineID(root *fsutil.Root) string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if v := strings.TrimSpace(readString(root, p)); v != "" {
			return v
		}
	}
	return ""
}

func readString(root *fsutil.Root, p string) string {
	s, err := root.ReadString(p)
	if err != nil {
		return ""
	}
	return s
}
