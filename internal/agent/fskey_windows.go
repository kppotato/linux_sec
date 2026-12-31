//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
)

// fsKey 返回目录所在文件系统的唯一标识（Windows 用卷名，如 C:），用于按文件系统维度维护隔离冷却状态。
func fsKey(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = filepath.Clean(dir)
	}
	if vol := filepath.VolumeName(abs); vol != "" {
		return "vol:" + strings.ToUpper(vol)
	}
	return "path:" + abs
}

// fileStatExtra Windows 无 POSIX 属主语义，返回 ok=false。
func fileStatExtra(os.FileInfo) (mode uint32, uid, gid int, ok bool) {
	return 0, 0, 0, false
}
