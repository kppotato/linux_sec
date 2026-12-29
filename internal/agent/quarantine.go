package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// quarantineMeta 隔离记录：记录来源、原始文件名、大小、发现时间与原因，便于人工恢复与离线分析。
type quarantineMeta struct {
	Source        string    `json:"source"` // wal / spool
	File          string    `json:"file"`
	QuarantinedAs string    `json:"quarantined_as"`
	Size          int64     `json:"size"`
	DiscoveredAt  time.Time `json:"discovered_at"`
	Reason        string    `json:"reason"`
}

// quarantineFile 统一 WAL / spool 的损坏文件隔离流程（绝不直接删除原始证据）：
//
//	读取文件状态 → 创建 quarantine 目录 → rename 原文件 → fsync 原目录 → fsync quarantine 目录
//	→ 写 meta.json（临时文件 fsync + 原子 rename）→ fsync quarantine 目录
//
// 任何一步失败都会尽量保持可恢复状态（原文件不删除；已移入隔离目录的保留在隔离目录），
// 返回已隔离路径与错误，由上层计数并进入健康告警。
func quarantineFile(source, srcPath, qdir, reason string, syncFn func(string) error) (string, error) {
	if syncFn == nil {
		syncFn = syncDirFn
	}
	info, statErr := os.Stat(srcPath)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return "", nil
		}
		return "", fmt.Errorf("隔离前读取文件状态失败: %w", statErr)
	}
	if err := os.MkdirAll(qdir, 0o755); err != nil {
		return "", fmt.Errorf("创建隔离目录失败: %w", err)
	}
	base := filepath.Base(srcPath)
	dst := filepath.Join(qdir, base)
	if _, err := os.Stat(dst); err == nil {
		dst = filepath.Join(qdir, fmt.Sprintf("%s.%d", base, time.Now().UnixNano()))
	}
	if err := os.Rename(srcPath, dst); err != nil {
		// rename 失败：原文件保留在原位置，不删除。
		return "", fmt.Errorf("移入隔离目录失败: %w", err)
	}
	var errs []error
	if err := syncFn(filepath.Dir(srcPath)); err != nil {
		errs = append(errs, fmt.Errorf("原目录 fsync 失败: %w", err))
	}
	if err := syncFn(qdir); err != nil {
		errs = append(errs, fmt.Errorf("隔离目录 fsync 失败: %w", err))
	}
	rec := quarantineMeta{
		Source:        source,
		File:          base,
		QuarantinedAs: filepath.Base(dst),
		Size:          info.Size(),
		DiscoveredAt:  time.Now().UTC(),
		Reason:        reason,
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		errs = append(errs, fmt.Errorf("序列化隔离元数据失败: %w", err))
		return dst, errors.Join(errs...)
	}
	metaPath := dst + ".meta.json"
	tmp := metaPath + ".tmp"
	writeMeta := func() error {
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(b); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if err := os.Rename(tmp, metaPath); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return nil
	}
	if err := writeMeta(); err != nil {
		errs = append(errs, fmt.Errorf("写入隔离元数据失败: %w", err))
	} else if err := syncFn(qdir); err != nil {
		errs = append(errs, fmt.Errorf("隔离元数据目录 fsync 失败: %w", err))
	}
	if len(errs) > 0 {
		return dst, errors.Join(errs...)
	}
	return dst, nil
}
