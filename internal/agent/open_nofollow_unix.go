//go:build !windows

package agent

import (
	"os"
	"syscall"
)

// openNoFollow 以 O_NOFOLLOW 打开文件：如果路径是符号链接则失败，避免通过符号链接读取目标内容。
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}
