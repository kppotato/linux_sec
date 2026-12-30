//go:build !windows

package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openRegularFileNoFollow 在同一文件描述符上拒绝符号链接、FIFO 与非普通文件。
func openRegularFileNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("文件 %s 不是普通文件", path)
	}
	return f, nil
}

// openPrivateFile 以 O_NOFOLLOW|O_NONBLOCK 安全打开敏感文件，并校验所有者与权限。
func openPrivateFile(path string) (*os.File, error) {
	f, err := openRegularFileNoFollow(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := verifyPrivateOwner(path, info); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// verifyPrivateOwner 校验敏感文件及其完整父路径的所有者、权限与组件类型。
func verifyPrivateOwner(path string, info os.FileInfo) error {
	if err := verifyPrivatePerm(path, info); err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("无法读取敏感文件 %s 的所有者信息", path)
	}
	uid := os.Getuid()
	if st.Uid != uint32(uid) && st.Uid != 0 {
		return fmt.Errorf("敏感文件 %s 所有者不可信（uid=%d）", path, st.Uid)
	}
	return verifyPrivateDirectoryPath(filepath.Dir(path), false)
}

// verifyPrivateDirectoryPath 检查完整目录路径，拒绝符号链接、非目录、非 root/运行用户所有，
// 以及非 sticky 的组/其他用户可写目录。允许 root 所有的 sticky 公共临时目录（如 /tmp）。
func verifyPrivateDirectoryPath(path string, allowMissing bool) error {
	if path == "" {
		return errors.New("敏感目录路径为空")
	}
	for _, part := range strings.Split(path, string(filepath.Separator)) {
		if part == ".." {
			return fmt.Errorf("敏感目录路径包含上级跳转 ..: %s", path)
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	uid := os.Getuid()
	current := string(filepath.Separator)
	rest := strings.TrimPrefix(abs, current)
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
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("敏感目录组件 %s 不是普通目录或为符号链接", current)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("无法读取敏感目录 %s 的所有者信息", current)
		}
		if st.Uid != uint32(uid) && st.Uid != 0 {
			return fmt.Errorf("敏感目录 %s 所有者不可信（uid=%d）", current, st.Uid)
		}
		if info.Mode().Perm()&0o022 != 0 && !(st.Uid == 0 && info.Mode()&os.ModeSticky != 0) {
			return fmt.Errorf("敏感目录 %s 权限过宽（禁止组/其他用户写，当前 %04o）", current, info.Mode().Perm())
		}
	}
	return nil
}

// lockCredentialDB 对凭据库加独占文件锁，防止多进程并发启动重复初始化或覆盖状态。
func lockCredentialDB(path string) (func(), error) {
	credentialInitMu.Lock()
	lockPath := path + ".lock"
	if err := verifyPrivateDirectoryPath(filepath.Dir(lockPath), false); err != nil {
		credentialInitMu.Unlock()
		return nil, fmt.Errorf("凭据库锁目录不安全: %w", err)
	}
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		credentialInitMu.Unlock()
		return nil, fmt.Errorf("安全打开凭据库锁失败: %w", err)
	}
	f := os.NewFile(uintptr(fd), lockPath)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		credentialInitMu.Unlock()
		return nil, fmt.Errorf("检查凭据库锁失败: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		credentialInitMu.Unlock()
		return nil, errors.New("凭据库锁必须是普通文件")
	}
	if err := verifyPrivateOwner(lockPath, info); err != nil {
		_ = f.Close()
		credentialInitMu.Unlock()
		return nil, fmt.Errorf("凭据库锁不安全: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		_ = f.Close()
		credentialInitMu.Unlock()
		return nil, errors.New("凭据库锁不得是硬链接")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		credentialInitMu.Unlock()
		return nil, fmt.Errorf("锁定凭据库失败: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
		credentialInitMu.Unlock()
	}, nil
}
