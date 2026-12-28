//go:build windows

package fsutil

import "os"

// Perm 在 Windows 上无法获取 unix 权限位，返回 ok=false。
func Perm(path string) (os.FileMode, bool) {
	return 0, false
}

// UID 在 Windows 上不可用。
func UID(path string) (int, bool) { return 0, false }

// IsSetuid 在 Windows 上不可用。
func IsSetuid(path string) bool { return false }

// IsSetgid 在 Windows 上不可用。
func IsSetgid(path string) bool { return false }
