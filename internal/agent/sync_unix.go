//go:build !windows

package agent

import (
	"fmt"
	"os"
)

// fsyncDir 对目录句柄执行 fsync（Linux/Unix 语义：持久化目录项与 rename 结果）。
func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("打开目录失败: %w", err)
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return fmt.Errorf("目录 fsync 失败: %w", err)
	}
	if err := d.Close(); err != nil {
		return fmt.Errorf("关闭目录失败: %w", err)
	}
	return nil
}
