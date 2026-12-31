//go:build !linux

package agent

import (
	"fmt"
	"os"
)

// openFileNoFollow 非 Linux 平台无 O_NOFOLLOW：先 Lstat 拒绝符号链接，再打开并复验类型。
func openFileNoFollow(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("拒绝符号链接目标: %s", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("目标不是普通文件: %s", path)
	}
	return os.Open(path)
}

func formatOpenError(path string, err error) error {
	return fmt.Errorf("打开文件失败 %s: %w", path, err)
}

// fileMetaFromInfo 非 Linux 平台提取可用元数据；dev/ino/ctime 不可用为 0。
func fileMetaFromInfo(info os.FileInfo) (sensitiveFileMeta, bool) {
	if info == nil {
		return sensitiveFileMeta{}, false
	}
	return sensitiveFileMeta{
		Size:    info.Size(),
		Mode:    uint32(info.Mode()),
		MtimeNS: info.ModTime().UnixNano(),
		Regular: info.Mode().IsRegular(),
	}, true
}
