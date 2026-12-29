//go:build windows

package agent

import "os"

// openNoFollow Windows 无 O_NOFOLLOW；调用方已在打开前用 Lstat 确认是普通文件，
// 打开后再用 f.Stat() 校验 Mode().IsRegular()，不会读取符号链接/设备内容。
func openNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}
