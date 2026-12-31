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

// fileStatExtra 返回文件权限与属主信息（仅 Unix 平台可用）。
func fileStatExtra(info os.FileInfo) (mode uint32, uid, gid int, ok bool) {
	if info == nil {
		return 0, 0, 0, false
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint32(st.Mode), int(st.Uid), int(st.Gid), true
	}
	return 0, 0, 0, false
}
