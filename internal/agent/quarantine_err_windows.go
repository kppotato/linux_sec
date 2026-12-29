//go:build windows

package agent

import (
	"errors"
	"syscall"
)

const (
	winErrorNotSameDevice = 17 // ERROR_NOT_SAME_DEVICE
	winErrorWriteProtect  = 19 // ERROR_WRITE_PROTECT
)

// isReadOnlyFS 判断错误是否由只读介质/只读卷导致（ERROR_WRITE_PROTECT）。
func isReadOnlyFS(err error) bool {
	return errors.Is(err, syscall.Errno(winErrorWriteProtect))
}

// isCrossDevice 判断错误是否由跨卷移动导致（ERROR_NOT_SAME_DEVICE）。
func isCrossDevice(err error) bool {
	return errors.Is(err, syscall.Errno(winErrorNotSameDevice))
}
