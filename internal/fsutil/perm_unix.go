//go:build !windows

package fsutil

import (
	"os"
	"syscall"
)

// Perm 返回文件的 unix 权限位（Go 的 FileMode，含 setuid/setgid/sticky 高位标志）。
func Perm(path string) (os.FileMode, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	return info.Mode(), true
}

// UID 返回文件属主 UID。
func UID(path string) (int, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// IsSetuid 判断是否设置了 setuid 位。
func IsSetuid(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSetuid != 0
}

// IsSetgid 判断是否设置了 setgid 位。
func IsSetgid(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSetgid != 0
}
