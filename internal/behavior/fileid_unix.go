//go:build unix

package behavior

import (
	"os"
	"syscall"
)

// fileIdentity 返回文件的 (dev, ino)，用于检测 audit 日志轮转（文件被替换）。
func fileIdentity(fi os.FileInfo) (dev, ino uint64) {
	if fi == nil {
		return 0, 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Dev), st.Ino
	}
	return 0, 0
}
