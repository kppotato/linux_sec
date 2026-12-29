//go:build !windows

package agent

import (
	"errors"
	"syscall"
)

// isReadOnlyFS 判断错误是否由只读文件系统导致（EROFS）。
func isReadOnlyFS(err error) bool {
	return errors.Is(err, syscall.EROFS)
}

// isCrossDevice 判断错误是否由跨设备/跨文件系统移动导致（EXDEV）。
func isCrossDevice(err error) bool {
	return errors.Is(err, syscall.EXDEV)
}
