package sysinfo

import (
	"os"
	"path/filepath"
	"testing"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

func writeFile(t *testing.T, dir, logical, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(logical))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDetectRuntimeContainer(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".dockerenv", "")
	writeFile(t, dir, "proc/1/cgroup", "12:memory:/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234abcd.slice/cri-containerd-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n")
	writeFile(t, dir, "proc/self/status", "Name:\tpython\nCapEff:\t0000003fffffffff\nUid:\t0\t0\t0\t0\n")
	writeFile(t, dir, "var/run/secrets/kubernetes.io/serviceaccount/token", "eyJhbGciOiJSUzI1NiJ9.demo")

	rt := DetectRuntime(fsutil.NewRoot(dir))
	if rt.Type != "container" {
		t.Fatalf("应判定为容器，实际 %s", rt.Type)
	}
	if rt.ContainerRuntime != "kubernetes" || !rt.Kubernetes {
		t.Fatalf("应识别为 kubernetes: %+v", rt)
	}
	if rt.ContainerID != "0123456789ab" {
		t.Fatalf("容器 ID 提取错误: %q", rt.ContainerID)
	}
	if !rt.Privileged {
		t.Fatalf("CapEff 全量应判定为特权容器: %+v", rt)
	}
}

func TestDetectRuntimeVM(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "proc/cpuinfo", "flags\t\t: fpu vme de hypervisor\n")
	writeFile(t, dir, "sys/class/dmi/id/product_name", "KVM\n")
	writeFile(t, dir, "sys/class/dmi/id/sys_vendor", "Red Hat\n")
	writeFile(t, dir, "proc/1/cgroup", "0::/init.scope\n")

	rt := DetectRuntime(fsutil.NewRoot(dir))
	if rt.Type != "vm" || rt.Virt != "kvm" {
		t.Fatalf("应判定为 kvm 虚拟机: %+v", rt)
	}
}

func TestDetectRuntimePhysical(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "proc/cpuinfo", "flags\t\t: fpu vme de pse\n")
	writeFile(t, dir, "sys/class/dmi/id/product_name", "PowerEdge R750\n")
	writeFile(t, dir, "proc/1/cgroup", "0::/init.scope\n")

	rt := DetectRuntime(fsutil.NewRoot(dir))
	if rt.Type != "physical" {
		t.Fatalf("应判定为物理机: %+v", rt)
	}
}

func TestDetectRoles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "proc/100/comm", "tidb-server\n")
	writeFile(t, dir, "proc/100/cmdline", "/usr/local/bin/tidb-server\x00-P\x004000\x00")
	writeFile(t, dir, "proc/100/status", "Name:\ttidb-server\nUid:\t1000\t1000\t1000\t1000\n")
	writeFile(t, dir, "proc/200/comm", "tikv-server\n")
	writeFile(t, dir, "proc/200/cmdline", "/usr/local/bin/tikv-server\x00")
	writeFile(t, dir, "proc/200/status", "Name:\ttikv-server\nUid:\t1000\t1000\t1000\t1000\n")
	writeFile(t, dir, "proc/300/comm", "nginx\n")
	writeFile(t, dir, "proc/300/cmdline", "nginx: master process /usr/sbin/nginx\x00")

	roles := DetectRoles(fsutil.NewRoot(dir))
	want := map[string]bool{"database:tidb": true, "database:tikv": true, "web:nginx": true}
	if len(roles) != len(want) {
		t.Fatalf("角色识别结果错误: %v", roles)
	}
	for _, r := range roles {
		if !want[r] {
			t.Fatalf("出现非预期角色: %v", roles)
		}
	}
	if RoleLabel("database:tidb") != "数据库 · TiDB" {
		t.Fatalf("角色展示名错误: %s", RoleLabel("database:tidb"))
	}
	if !IsDBProcName("tidb-server") || IsDBProcName("nginx") {
		t.Fatalf("IsDBProcName 判断错误")
	}
}
