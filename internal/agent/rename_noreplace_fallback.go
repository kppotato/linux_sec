package agent

import "os"

// renameNoReplaceFallback 原子 no-replace 移动降级方案：优先使用硬链接（目标已存在时 Link 失败，不会覆盖），
// 再删除源文件；文件系统不支持硬链接时退回 Lstat 检查 + Rename。
// 不直接调用 os.Rename 作为首选，因为 Windows 上它使用 MOVEFILE_REPLACE_EXISTING 会覆盖目标。
func renameNoReplaceFallback(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return os.Remove(src)
	} else if os.IsExist(err) {
		return err
	}
	if _, err := os.Lstat(dst); err == nil {
		return os.ErrExist
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.Rename(src, dst)
}
