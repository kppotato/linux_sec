//go:build !windows

package agent

import (
	"os"
	"syscall"
)

// openNoFollow 以 O_NOFOLLOW|O_NONBLOCK 打开文件：
//   - O_NOFOLLOW：路径是符号链接时直接失败，避免读取链接目标；
//   - O_NONBLOCK：即使 Lstat 之后文件被并发替换成 FIFO，打开也不会阻塞；
//   - 调用方打开后必须再用 f.Stat() 校验确实是普通文件。
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
