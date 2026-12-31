package containers

import (
	"os"
	"path/filepath"
	"testing"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

func TestMakeContainerInstanceKey(t *testing.T) {
	if got := MakeContainerInstanceKey("docker", "", "a1b2c3d4e5f6"); got != "docker|a1b2c3d4e5f6" {
		t.Fatalf("实例身份应包含 runtime+id: %q", got)
	}
	if got := MakeContainerInstanceKey("containerd", "pod-uid-1", "a1b2c3d4e5f6"); got != "containerd|pod-uid-1|a1b2c3d4e5f6" {
		t.Fatalf("K8s 实例身份应包含 pod UID: %q", got)
	}
	if got := MakeContainerInstanceKey("", "", ""); got != "" {
		t.Fatalf("信息不足时不得伪造实例身份: %q", got)
	}
	if MakeContainerInstanceKey("docker", "", "id-1") == MakeContainerInstanceKey("docker", "", "id-2") {
		t.Fatalf("不同容器实例不得共享 InstanceKey")
	}
}

func TestResolveContainerFromCgroupSetsInstanceKey(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "proc", "1234")
	if err := os.MkdirAll(filepath.Join(p, "root", "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "root", "etc", "hostname"), []byte("web\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cg := "12:memory:/docker/1111111111111111111111111111111111111111111111111111111111111111\n"
	ref := ResolveContainerFromCgroup(fsutil.NewRoot(dir), 1234, cg)
	if ref == nil {
		t.Fatal("应解析出容器引用")
	}
	if ref.InstanceKey != "docker|1111111111111111111111111111111111111111111111111111111111111111" {
		t.Fatalf("InstanceKey 应与逻辑 Key 分离且包含实例 ID: %+v", ref)
	}
	if ref.Key != "docker|web" {
		t.Fatalf("逻辑 Key 不应包含实例 ID: %+v", ref)
	}
}
