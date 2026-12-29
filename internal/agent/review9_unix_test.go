//go:build !windows

package agent

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestOpenNoFollowUnixFIFO 验证 P1-2：Unix 以 O_NONBLOCK 打开 FIFO 不会阻塞，
// 且 hashFileLimited 通过 fstat 识别非普通文件后直接标记不完整，不读取内容。
// 该测试覆盖 Lstat 与 Open 之间普通文件被并发替换为 FIFO 的场景。
func TestOpenNoFollowUnixFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "swapped.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("当前环境不支持 FIFO: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f, err := openNoFollow(fifo)
		if err == nil {
			fi, serr := f.Stat()
			if serr == nil && fi.Mode().IsRegular() {
				t.Errorf("FIFO 不应被识别为普通文件")
			}
			_ = f.Close()
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("openNoFollow 打开 FIFO 发生阻塞（缺少 O_NONBLOCK）")
	}
	hash, readBytes, validBytes, incomplete, err := hashFileLimited(fifo, 1024)
	if err != nil || hash != "" || readBytes != 0 || validBytes != 0 || !incomplete {
		t.Fatalf("FIFO 应跳过哈希并标记不完整: hash=%q read=%d valid=%d incomplete=%v err=%v",
			hash, readBytes, validBytes, incomplete, err)
	}
}
