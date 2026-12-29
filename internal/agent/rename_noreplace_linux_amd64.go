//go:build linux && amd64

package agent

import (
	"syscall"
	"unsafe"
)

const sysRenameat2 = 316 // linux/amd64: renameat2

// renameNoReplace 使用 Linux renameat2(RENAME_NOREPLACE) 原子移动：目标已存在时返回 EEXIST，
// 绝不覆盖已有隔离证据；内核/文件系统不支持时退回 Link+Lstat 方案。
func renameNoReplace(src, dst string) error {
	sp, err := syscall.BytePtrFromString(src)
	if err != nil {
		return err
	}
	dp, err := syscall.BytePtrFromString(dst)
	if err != nil {
		return err
	}
	dirfd := -100 // AT_FDCWD
	const renameNoReplaceFlag = 1
	_, _, errno := syscall.Syscall6(sysRenameat2,
		uintptr(dirfd), uintptr(unsafe.Pointer(sp)),
		uintptr(dirfd), uintptr(unsafe.Pointer(dp)),
		uintptr(renameNoReplaceFlag), 0)
	if errno == 0 {
		return nil
	}
	if errno == syscall.ENOSYS || errno == syscall.EINVAL || errno == syscall.EOPNOTSUPP {
		return renameNoReplaceFallback(src, dst)
	}
	return errno
}
