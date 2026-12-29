//go:build windows

package server

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openPrivateFile 拒绝重解析点（符号链接/Junction）与非普通文件，避免 TOCTOU。
func openPrivateFile(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil,
		syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var st syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &st); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	if st.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("敏感文件 %s 不是普通文件或为重解析点", path)
	}
	return os.NewFile(uintptr(h), path), nil
}

// verifyPrivateOwner Windows 无 POSIX 权限位语义，仅校验父目录不是重解析点。
func verifyPrivateOwner(path string, info os.FileInfo) error {
	if err := verifyPrivatePerm(path, info); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	dinfo, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("检查敏感目录 %s 失败: %w", dir, err)
	}
	if !dinfo.IsDir() || dinfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("敏感目录 %s 不是普通目录或为符号链接", dir)
	}
	return nil
}

// lockCredentialDB 仅用于 Windows 开发机本地编译测试（生产只部署 Linux，使用 flock 跨进程独占锁）。
func lockCredentialDB(path string) (func(), error) {
	credentialInitMu.Lock()
	lockPath := path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		credentialInitMu.Unlock()
		return nil, fmt.Errorf("打开凭据库锁失败: %w", err)
	}
	return func() {
		_ = f.Close()
		credentialInitMu.Unlock()
	}, nil
}
