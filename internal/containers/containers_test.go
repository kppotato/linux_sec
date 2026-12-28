package containers

import (
	"os"
	"path/filepath"
	"testing"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

func writeF(t *testing.T, dir, logical, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(logical))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const (
	testK8sID    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testDockerID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func buildContainerFixture(t *testing.T) *fsutil.Root {
	t.Helper()
	dir := t.TempDir()
	k8sCgroup := "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod8f3c2a11.slice/cri-containerd-" + testK8sID + ".scope\n"

	writeF(t, dir, "proc/1/cgroup", "0::/init.scope\n")
	writeF(t, dir, "proc/1/comm", "systemd\n")
	writeF(t, dir, "proc/1/status", "Name:\tsystemd\nUid:\t0\t0\t0\t0\n")

	// 容器 A（K8s 特权 Pod）
	writeF(t, dir, "proc/2001/cgroup", k8sCgroup)
	writeF(t, dir, "proc/2001/comm", "checkout-api\n")
	writeF(t, dir, "proc/2001/status", "Name:\tcheckout-api\nUid:\t0\t0\t0\t0\nCapEff:\t0000003fffffffff\n")
	writeF(t, dir, "proc/2001/environ", "PATH=/usr/bin\x00DB_PASSWORD=secret\x00REDIS_HOST=redis\x00")
	writeF(t, dir, "proc/2001/root/etc/hostname", "checkout-api-7d9f\n")
	writeF(t, dir, "proc/2001/mountinfo", "100 50 0:30 / / rw,relatime - overlay overlay rw\n"+
		"101 100 8:1 /var/lib/docker /host/docker rw,relatime - ext4 /dev/sda1 rw\n"+
		"102 100 0:32 / /var/run/docker.sock rw,relatime - tmpfs none rw\n")
	writeF(t, dir, "proc/2001/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
		"   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0 0 20001 1 0 100 0 0 10 0\n"+
		"   1: 0A00000A:1F90 1400000A:18EB 01 00000000:00000000 00:00000000 00000000     0 0 20002 1 0 100 0 0 10 0\n"+
		"   2: 0A00000A:9C40 097100CB:115C 01 00000000:00000000 00:00000000 00000000     0 0 20003 1 0 100 0 0 10 0\n")
	writeF(t, dir, "proc/2002/cgroup", k8sCgroup)
	writeF(t, dir, "proc/2002/comm", "nginx\n")
	writeF(t, dir, "proc/2002/status", "Name:\tnginx\nUid:\t101\t101\t101\t101\nCapEff:\t00000000a80425fb\n")
	writeF(t, dir, "sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod8f3c2a11.slice/cri-containerd-"+testK8sID+".scope/memory.current", "268435456\n")
	writeF(t, dir, "sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod8f3c2a11.slice/cri-containerd-"+testK8sID+".scope/memory.max", "536870912\n")
	writeF(t, dir, "sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod8f3c2a11.slice/cri-containerd-"+testK8sID+".scope/cpu.stat", "usage_usec 12345678\n")

	// 容器 B（Docker 普通容器）
	dockerCgroup := "0::/system.slice/docker-" + testDockerID + ".scope\n"
	writeF(t, dir, "proc/2100/cgroup", dockerCgroup)
	writeF(t, dir, "proc/2100/comm", "nginx\n")
	writeF(t, dir, "proc/2100/status", "Name:\tnginx\nUid:\t101\t101\t101\t101\nCapEff:\t00000000a80425fb\n")
	writeF(t, dir, "proc/2100/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
		"   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101 0 21001 1 0 100 0 0 10 0\n"+
		"   1: 0A00000B:0050 1E00000A:0CEA 01 00000000:00000000 00:00000000 00000000   101 0 21002 1 0 100 0 0 10 0\n")
	writeF(t, dir, "sys/fs/cgroup/system.slice/docker-"+testDockerID+".scope/memory.current", "67108864\n")

	// 宿主机进程（非容器）不应被归入。
	writeF(t, dir, "proc/900/cgroup", "0::/system.slice/dockerd.service\n")
	writeF(t, dir, "proc/900/comm", "dockerd\n")
	return fsutil.NewRoot(dir)
}

func TestDiscoverFromProc(t *testing.T) {
	root := buildContainerFixture(t)
	cs := Discover(root, Options{DisableDockerAPI: true})
	if len(cs) != 2 {
		t.Fatalf("应发现 2 个容器，实际 %d: %+v", len(cs), cs)
	}

	byShort := map[string]int{}
	for i, c := range cs {
		byShort[c.ShortID] = i
	}

	// 容器 A：K8s 特权容器。
	idx, ok := byShort[testK8sID[:12]]
	if !ok {
		t.Fatalf("未发现 K8s 容器: %+v", cs)
	}
	a := cs[idx]
	if a.Runtime != "containerd" || !a.Kubernetes {
		t.Errorf("运行时/K8s 判定错误: %+v", a)
	}
	if a.Pod != "pod-8f3c2a11" {
		t.Errorf("Pod 提取错误: %q", a.Pod)
	}
	if !a.Privileged {
		t.Errorf("CapEff 全量应判定特权容器")
	}
	if a.Name != "checkout-api" || a.Hostname != "checkout-api-7d9f" {
		t.Errorf("容器名/hostname 错误: %q %q", a.Name, a.Hostname)
	}
	if len(a.PIDs) != 2 || a.InitPID != 2001 {
		t.Errorf("PID 归组错误: pids=%v init=%d", a.PIDs, a.InitPID)
	}
	if len(a.EnvKeys) != 1 || a.EnvKeys[0] != "DB_PASSWORD" {
		t.Errorf("敏感环境变量名错误: %v", a.EnvKeys)
	}
	// 挂载：块设备 + docker.sock。
	foundSock, foundExt4 := false, false
	for _, m := range a.Mounts {
		if m.Dest == "/var/run/docker.sock" {
			foundSock = true
		}
		if m.FSType == "ext4" {
			foundExt4 = true
		}
	}
	if !foundSock || !foundExt4 {
		t.Errorf("挂载解析错误: %+v", a.Mounts)
	}
	// 连接：8080 监听 + 2 条 ESTABLISHED。
	listen, est := 0, 0
	hasMinerConn := false
	for _, c := range a.Connections {
		if c.State == "LISTEN" && c.LocalPort == 8080 {
			listen++
		}
		if c.State == "ESTABLISHED" {
			est++
			if c.RemoteIP == "203.0.113.9" && c.RemotePort == 4444 {
				hasMinerConn = true
			}
		}
	}
	if listen != 1 || est != 2 || !hasMinerConn {
		t.Errorf("连接解析错误: listen=%d est=%d has4444=%v conns=%+v", listen, est, hasMinerConn, a.Connections)
	}
	if len(a.Ports) != 1 || a.Ports[0] != 8080 {
		t.Errorf("监听端口列表错误: %v", a.Ports)
	}
	// 资源。
	if a.MemUsedMB != 256 || a.MemLimitMB != 512 {
		t.Errorf("内存统计错误: used=%d limit=%d", a.MemUsedMB, a.MemLimitMB)
	}
	if a.CPUUsageSec < 12 || a.CPUUsageSec > 13 {
		t.Errorf("CPU 统计错误: %v", a.CPUUsageSec)
	}

	// 容器 B：普通 Docker 容器。
	idx, ok = byShort[testDockerID[:12]]
	if !ok {
		t.Fatalf("未发现 Docker 容器: %+v", cs)
	}
	b := cs[idx]
	if b.Runtime != "docker" || b.Privileged || b.Kubernetes {
		t.Errorf("Docker 容器属性错误: %+v", b)
	}
	if b.User != "uid=101" {
		t.Errorf("用户判定错误: %q", b.User)
	}
	if b.MemUsedMB != 64 || b.MemLimitMB != 0 {
		t.Errorf("Docker 容器内存统计错误: %+v", b)
	}
}

func TestClassifyCgroup(t *testing.T) {
	cases := []struct {
		cg      string
		id      string
		runtime string
		k8s     bool
	}{
		{"0::/system.slice/docker-" + testDockerID + ".scope\n", testDockerID, "docker", false},
		{"0::/kubepods/burstable/pod1234abcd/" + testK8sID + "\n", testK8sID, "containerd", true},
		{"0::/kubepods.slice/cri-containerd-" + testK8sID + ".scope\n", testK8sID, "containerd", true},
		{"0::/machine.slice/libpod-" + testDockerID + ".scope\n", testDockerID, "podman", false},
		{"0::/init.scope\n", "", "", false},
	}
	for _, c := range cases {
		id, rt, k8s, _ := classifyCgroup(c.cg)
		if id != c.id || rt != c.runtime || k8s != c.k8s {
			t.Errorf("classifyCgroup(%q) = (%q,%q,%v)，期望 (%q,%q,%v)", c.cg, id, rt, k8s, c.id, c.runtime, c.k8s)
		}
	}
}

func TestDecodeAddr(t *testing.T) {
	ip, port, ok := decodeAddr("0100007F:0016")
	if !ok || ip != "127.0.0.1" || port != 22 {
		t.Fatalf("IPv4 解析错误: %s %d %v", ip, port, ok)
	}
	ip, port, ok = decodeAddr("00000000000000000000000000000000:1F90")
	if !ok || ip != "::" || port != 8080 {
		t.Fatalf("IPv6 解析错误: %s %d %v", ip, port, ok)
	}
}
