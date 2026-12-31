//go:build linux

package agent

import (
	"fmt"
	"os"
	"syscall"
)

// openFileNoFollow 以 O_NOFOLLOW 打开普通文件，避免校验时被符号链接替换。
func openFileNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// fileMetaFromInfo 提取同一文件句柄的完整元数据（dev/ino/size/mode/uid/gid/mtime/ctime）。
func fileMetaFromInfo(info os.FileInfo) (sensitiveFileMeta, bool) {
	if info == nil {
		return sensitiveFileMeta{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return sensitiveFileMeta{}, false
	}
	return sensitiveFileMeta{
		Dev:     uint64(st.Dev),
		Ino:     uint64(st.Ino),
		Size:    st.Size,
		Mode:    uint32(st.Mode),
		UID:     int(st.Uid),
		GID:     int(st.Gid),
		MtimeNS: st.Mtim.Nano(),
		CtimeNS: st.Ctim.Nano(),
		Regular: info.Mode().IsRegular(),
	}, true
}

func isSymlinkOpenError(err error) bool {
	return err == syscall.ELOOP
}

func formatOpenError(path string, err error) error {
	if isSymlinkOpenError(err) {
		return fmt.Errorf("拒绝符号链接目标: %s", path)
	}
	return err
}
