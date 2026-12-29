//go:build !windows

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// fsKey 返回目录所在文件系统的唯一标识（Unix 用 st_dev），用于按文件系统维度维护隔离冷却状态。
func fsKey(dir string) string {
	clean := filepath.Clean(dir)
	for _, p := range []string{clean, filepath.Dir(clean)} {
		if info, err := os.Stat(p); err == nil {
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				return fmt.Sprintf("dev:%d", st.Dev)
			}
		}
	}
	return "path:" + clean
}
