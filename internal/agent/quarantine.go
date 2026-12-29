package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// quarantineMeta 隔离记录：记录来源、原始文件名、大小、SHA256、发现时间与原因，便于人工恢复与离线取证。
type quarantineMeta struct {
	Source        string    `json:"source"` // wal / spool
	File          string    `json:"file"`
	QuarantinedAs string    `json:"quarantined_as"`
	Size          int64     `json:"size"`
	SHA256        string    `json:"sha256,omitempty"`
	DiscoveredAt  time.Time `json:"discovered_at"`
	Reason        string    `json:"reason"`
}

// QuarantineResult 隔离结果。关键在于区分"文件是否已从原目录移走"：
//   - Moved=false：原文件仍在原位置，调用方必须保留其索引/容量统计，后续重试隔离；
//   - Moved=true：文件已在 quarantine 目录（即使后续目录 fsync / meta 写入失败），
//     原路径已不存在，调用方应从原索引移除，同时通过 Err 上报持久化告警。
type QuarantineResult struct {
	Moved bool
	Path  string
	Err   error
}

// quarantineFile 统一 WAL / spool 的损坏文件隔离流程（绝不直接删除原始证据）：
//
//	读取文件状态 → 创建 quarantine 目录 → rename 原文件 → fsync 原目录 → fsync quarantine 目录
//	→ 写 meta.json（临时文件 fsync + 原子 rename）→ fsync quarantine 目录
//
// 仅在隔离时读取一次原始内容计算 SHA256（正常 WAL/spool 写入不增加哈希开销）。
// 任何一步失败都尽量保持可恢复状态，返回 Moved 表示文件是否已移离原目录，Err 汇总失败步骤。
func quarantineFile(source, srcPath, qdir, reason string, syncFn func(string) error) QuarantineResult {
	if syncFn == nil {
		syncFn = syncDirFn
	}
	info, statErr := os.Stat(srcPath)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return QuarantineResult{}
		}
		return QuarantineResult{Err: fmt.Errorf("隔离前读取文件状态失败: %w", statErr)}
	}
	if err := os.MkdirAll(qdir, 0o755); err != nil {
		// 隔离目录不可用：原文件保留在原位置，Moved=false，由调用方保留索引后续重试。
		return QuarantineResult{Err: fmt.Errorf("创建隔离目录失败: %w", err)}
	}
	base := filepath.Base(srcPath)
	dst := filepath.Join(qdir, base)
	if _, err := os.Stat(dst); err == nil {
		dst = filepath.Join(qdir, fmt.Sprintf("%s.%d", base, time.Now().UnixNano()))
	}
	if err := os.Rename(srcPath, dst); err != nil {
		// rename 失败：原文件仍在原位置，不删除，Moved=false。
		return QuarantineResult{Err: fmt.Errorf("移入隔离目录失败: %w", err)}
	}
	// rename 成功：原路径已不存在，后续无论 fsync/meta 是否失败都视为已移动（保留隔离文件并告警）。
	res := QuarantineResult{Moved: true, Path: dst}
	var errs []error
	if err := syncFn(filepath.Dir(srcPath)); err != nil {
		errs = append(errs, fmt.Errorf("原目录 fsync 失败: %w", err))
	}
	if err := syncFn(qdir); err != nil {
		errs = append(errs, fmt.Errorf("隔离目录 fsync 失败: %w", err))
	}
	// 仅隔离时计算一次原始文件哈希，供后续确认隔离文件是否被修改（取证/离线分析）。
	hash := ""
	if data, err := os.ReadFile(dst); err != nil {
		errs = append(errs, fmt.Errorf("读取隔离文件计算 SHA256 失败: %w", err))
	} else {
		hash = sha256Hex(data)
	}
	rec := quarantineMeta{
		Source:        source,
		File:          base,
		QuarantinedAs: filepath.Base(dst),
		Size:          info.Size(),
		SHA256:        hash,
		DiscoveredAt:  time.Now().UTC(),
		Reason:        reason,
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		errs = append(errs, fmt.Errorf("序列化隔离元数据失败: %w", err))
		res.Err = errors.Join(errs...)
		return res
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
		res.Err = errors.Join(errs...)
	}
	return res
}
