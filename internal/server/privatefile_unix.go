//go:build !windows

package server

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openPrivateFile 以 O_NOFOLLOW|O_NONBLOCK 安全打开敏感文件，避免 Lstat 与 Open 之间被替换为符号链接或 FIFO。
func openPrivateFile(path string) (*os.File, error) {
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
		return nil, fmt.Errorf("敏感文件 %s 不是普通文件", path)
	}
	if err := verifyPrivateOwner(path, info); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// verifyPrivateOwner 校验文件与父目录的所有者及权限（拒绝其他用户读写、符号链接父目录）。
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
	dir := filepath.Dir(path)
	dinfo, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("检查敏感目录 %s 失败: %w", dir, err)
	}
	if !dinfo.IsDir() || dinfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("敏感目录 %s 不是普通目录或为符号链接", dir)
	}
	if dinfo.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("敏感目录 %s 权限过宽（禁止组/其他用户写，当前 %04o）", dir, dinfo.Mode().Perm())
	}
	if dst, ok := dinfo.Sys().(*syscall.Stat_t); ok {
		if dst.Uid != uint32(uid) && dst.Uid != 0 {
			return fmt.Errorf("敏感目录 %s 所有者不可信（uid=%d）", dir, dst.Uid)
		}
	}
	return nil
}

// lockCredentialDB 对凭据库加独占文件锁，防止多进程并发启动重复初始化或覆盖状态。
func lockCredentialDB(path string) (func(), error) {
	credentialInitMu.Lock()
	lockPath := path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		credentialInitMu.Unlock()
		return nil, fmt.Errorf("打开凭据库锁失败: %w", err)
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
