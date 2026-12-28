package fsutil

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestRootPathAndLogical(t *testing.T) {
	dir := t.TempDir()
	root := NewRoot(dir)
	if got := root.Path("/etc/passwd"); got != filepath.ToSlash(dir)+"/etc/passwd" {
		t.Fatalf("Path 错误: %s", got)
	}
	if got := root.Logical(root.Path("/etc/passwd")); got != "/etc/passwd" {
		t.Fatalf("Logical 往返错误: %s", got)
	}
	// Glob 结果会被 filepath.Clean 规范化，Logical 仍需还原为逻辑路径。
	if err := os.MkdirAll(filepath.Join(dir, "etc", "cron.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "etc", "cron.d", "backdoor"), []byte("* * * * * root /tmp/x.sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	matches := root.Glob("/etc/cron.d/*")
	if len(matches) != 1 || matches[0] != "/etc/cron.d/backdoor" {
		t.Fatalf("Glob 逻辑路径错误: %v", matches)
	}
	// 相对路径（./ 前缀）也应正确还原。
	rel, err := filepath.Rel(mustGetwd(t), dir)
	if err == nil {
		relRoot := NewRoot("./" + filepath.ToSlash(rel))
		if got := relRoot.Logical(relRoot.Path("/etc/cron.d/backdoor")); got != "/etc/cron.d/backdoor" {
			t.Fatalf("相对根 Logical 错误: %s", got)
		}
	}
}

func TestSplitLines(t *testing.T) {
	lines := SplitLines([]byte("\xEF\xBB\xBFa\r\nb\n\nc"))
	if len(lines) != 4 || lines[0] != "a" || lines[1] != "b" || lines[3] != "c" {
		t.Fatalf("SplitLines 错误: %#v", lines)
	}
}

func TestNewRootLive(t *testing.T) {
	for _, s := range []string{"", "/"} {
		r := NewRoot(s)
		if !r.IsLive() {
			t.Fatalf("%q 应为真实根", s)
		}
		if r.Path("/etc/passwd") != "/etc/passwd" {
			t.Fatalf("真实根 Path 错误: %s", r.Path("/etc/passwd"))
		}
	}
}

func TestWalkMaxEntries(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 10; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d", i)), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root := NewRoot(dir)
	count := 0
	err := root.Walk("/", WalkOptions{MaxEntries: 3}, func(_ string, _ os.DirEntry) error {
		count++
		return nil
	})
	if err != nil || count != 3 {
		t.Fatalf("Walk 应受 MaxEntries 限制: count=%d err=%v", count, err)
	}
	count = 0
	_ = root.Walk("/", WalkOptions{}, func(_ string, _ os.DirEntry) error {
		count++
		return nil
	})
	if count != 10 {
		t.Fatalf("默认上限下应遍历全部 10 个文件: count=%d", count)
	}
}

func mustGetwd(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return wd
}
