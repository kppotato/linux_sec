//go:build windows

package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openRegularFileNoFollow 使用 FILE_FLAG_OPEN_REPARSE_POINT 打开同一句柄，拒绝重解析点与目录。
func openRegularFileNoFollow(path string) (*os.File, error) {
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
		return nil, fmt.Errorf("文件 %s 不是普通文件或为重解析点", path)
	}
	return os.NewFile(uintptr(h), path), nil
}

// openPrivateFile 拒绝重解析点（符号链接/Junction）与非普通文件，避免 TOCTOU。
func openPrivateFile(path string) (*os.File, error) {
	return openRegularFileNoFollow(path)
}

// verifyPrivateOwner Windows 无 POSIX 所有权/权限语义，检查完整父路径且拒绝重解析点。
func verifyPrivateOwner(path string, info os.FileInfo) error {
	if err := verifyPrivatePerm(path, info); err != nil {
		return err
	}
	return verifyPrivateDirectoryPath(filepath.Dir(path), false)
}

func verifyPrivateDirectoryPath(path string, allowMissing bool) error {
	if path == "" {
		return errors.New("敏感目录路径为空")
	}
	normalized := strings.ReplaceAll(path, "/", string(filepath.Separator))
	for _, part := range strings.Split(normalized, string(filepath.Separator)) {
		if part == ".." {
			return fmt.Errorf("敏感目录路径包含上级跳转 ..: %s", path)
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	volume := filepath.VolumeName(abs)
	current := volume + string(filepath.Separator)
	rest := strings.TrimLeft(strings.TrimPrefix(abs, volume), string(filepath.Separator))
	if rest == "" {
		return nil
	}
	for _, part := range strings.Split(rest, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) && allowMissing {
			return nil
		}
		if err != nil {
			return fmt.Errorf("检查敏感目录组件 %s 失败: %w", current, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("敏感目录组件 %s 不是普通目录或为重解析点", current)
		}
	}
	return nil
}

// lockCredentialDB 仅用于 Windows 开发机本地编译测试（生产只部署 Linux，使用 flock 跨进程独占锁）。
func lockCredentialDB(path string) (func(), error) {
	credentialInitMu.Lock()
	lockPath := path + ".lock"
	if err := verifyPrivateDirectoryPath(filepath.Dir(lockPath), false); err != nil {
		credentialInitMu.Unlock()
		return nil, fmt.Errorf("凭据库锁目录不安全: %w", err)
	}
	p, err := syscall.UTF16PtrFromString(lockPath)
	if err != nil {
		credentialInitMu.Unlock()
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		credentialInitMu.Unlock()
		return nil, fmt.Errorf("安全打开凭据库锁失败: %w", err)
	}
	var st syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &st); err != nil {
		_ = syscall.CloseHandle(h)
		credentialInitMu.Unlock()
		return nil, fmt.Errorf("检查凭据库锁失败: %w", err)
	}
	if st.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = syscall.CloseHandle(h)
		credentialInitMu.Unlock()
		return nil, errors.New("凭据库锁不得是目录或重解析点")
	}
	f := os.NewFile(uintptr(h), lockPath)
	return func() {
		_ = f.Close()
		credentialInitMu.Unlock()
	}, nil
}
