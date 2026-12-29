//go:build windows

package agent

import (
	"errors"
	"os"
	"syscall"
)

const (
	fileFlagOpenReparsePoint  = 0x00200000
	fileAttributeReparsePoint = 0x0400
	fileAttributeDirectory    = 0x0010
)

// openNoFollow 使用 Windows 原生 CreateFile 以 FILE_FLAG_OPEN_REPARSE_POINT 打开文件：
// 不跟随符号链接 / junction 等 reparse point（打开的是链接本身），打开后通过文件句柄
// GetFileInformationByHandle 校验属性，确认不是 reparse point / 目录后才返回；
// 不等价于普通 os.Open（os.Open 会跟随 reparse point）。
func openNoFollow(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		return nil, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&fileAttributeReparsePoint != 0 {
		_ = syscall.CloseHandle(h)
		return nil, errors.New("拒绝打开 reparse point / 符号链接")
	}
	if info.FileAttributes&fileAttributeDirectory != 0 {
		_ = syscall.CloseHandle(h)
		return nil, errors.New("路径是目录，不是普通文件")
	}
	return os.NewFile(uintptr(h), path), nil
}
