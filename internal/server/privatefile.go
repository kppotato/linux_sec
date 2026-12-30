package server

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// credentialInitMu 保证同进程内并发初始化凭据库不会重复执行。
var credentialInitMu sync.Mutex

// errDirSync 表示父目录 fsync 失败；此时 rename 可能已生效，事务层必须尝试回滚。
var errDirSync = errors.New("父目录 fsync 失败")

// persistHooks 为事务式持久化提供故障注入点（用于验证任意写入阶段失败都不提交内存状态）。
type persistHooks struct {
	CreateTemp func(dir, pattern string) (*os.File, error)
	Chmod      func(f *os.File, mode os.FileMode) error
	Write      func(f *os.File, data []byte) (int, error)
	Sync       func(f *os.File) error
	Close      func(f *os.File) error
	Rename     func(oldpath, newpath string) error
	DirSync    func(d *os.File) error
	Append     func(path string, data []byte) error // 审计日志追加故障注入
}

func ensurePrivateDirectory(path string, mode os.FileMode) error {
	if err := verifyPrivateDirectoryPath(path, true); err != nil {
		return err
	}
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	return verifyPrivateDirectoryPath(path, false)
}

func defaultPersistHooks() persistHooks {
	return persistHooks{
		CreateTemp: os.CreateTemp,
		Chmod:      func(f *os.File, mode os.FileMode) error { return f.Chmod(mode) },
		Write:      func(f *os.File, data []byte) (int, error) { return f.Write(data) },
		Sync:       func(f *os.File) error { return f.Sync() },
		Close:      func(f *os.File) error { return f.Close() },
		Rename:     os.Rename,
		DirSync:    dirSyncDefault,
	}
}

// atomicWritePrivate 以 0600 原子写敏感文件，并同步目录，避免掉电丢失。
func atomicWritePrivate(path string, data []byte) error {
	return atomicWritePrivateWithHooks(path, data, defaultPersistHooks())
}

// atomicWritePrivateWithHooks 执行完整的 0600 原子写：校验临时文件权限、写入、fsync、
// rename、父目录 fsync。任一步失败都返回明确错误，父目录 fsync 失败标记为 errDirSync。
func atomicWritePrivateWithHooks(path string, data []byte, h persistHooks) error {
	dir := filepath.Dir(path)
	if err := verifyPrivateDirectoryPath(dir, false); err != nil {
		return fmt.Errorf("敏感文件父目录不安全: %w", err)
	}
	tmp, err := h.CreateTemp(dir, ".sentinel-private-*")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := h.Chmod(tmp, 0o600); err != nil {
		_ = h.Close(tmp)
		return fmt.Errorf("设置临时文件权限失败: %w", err)
	}
	n, err := h.Write(tmp, data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		_ = h.Close(tmp)
		return fmt.Errorf("写入临时文件失败: %w", err)
	}
	if err := h.Sync(tmp); err != nil {
		_ = h.Close(tmp)
		return fmt.Errorf("fsync 临时文件失败: %w", err)
	}
	if err := h.Close(tmp); err != nil {
		return fmt.Errorf("关闭临时文件失败: %w", err)
	}
	if err := h.Rename(tmpName, path); err != nil {
		return fmt.Errorf("原子替换失败: %w", err)
	}
	ok = true
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", errDirSync, err)
	}
	if err := h.DirSync(d); err != nil {
		_ = d.Close()
		return fmt.Errorf("%w: %v", errDirSync, err)
	}
	if err := d.Close(); err != nil {
		return fmt.Errorf("%w: %v", errDirSync, err)
	}
	return nil
}

// readPrivateFile 安全读取敏感凭据文件：拒绝符号链接、非普通文件、权限过宽、
// 不可信所有者与不可信父目录，并在打开后二次校验（防 TOCTOU）。
func readPrivateFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("检查敏感文件 %s 失败: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("敏感文件 %s 必须是普通文件，拒绝符号链接或特殊文件", path)
	}
	if err := verifyPrivateOwner(path, info); err != nil {
		return nil, err
	}
	f, err := openPrivateFile(path)
	if err != nil {
		return nil, fmt.Errorf("安全打开敏感文件 %s 失败: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("敏感文件 %s 打开后不再是普通文件", path)
	}
	if err := verifyPrivateOwner(path, fi); err != nil {
		return nil, err
	}
	const maxPrivateFile = 4 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxPrivateFile+1))
	if err != nil {
		return nil, fmt.Errorf("读取敏感文件 %s 失败: %w", path, err)
	}
	if len(data) > maxPrivateFile {
		return nil, fmt.Errorf("敏感文件 %s 超过 %d 字节上限", path, maxPrivateFile)
	}
	return data, nil
}

// readPrivateFileOptional 与 readPrivateFile 相同，但文件不存在时返回 nil, nil。
func readPrivateFileOptional(path string) ([]byte, error) {
	data, err := readPrivateFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// warnSecurity 输出不含任何敏感明文的安全告警。
func warnSecurity(format string, args ...any) {
	log.Printf("[server][SECURITY] "+format, args...)
}
