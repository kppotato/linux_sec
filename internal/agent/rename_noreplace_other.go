//go:build !linux

package agent

// renameNoReplace 非 Linux 平台（Windows/macOS 等）使用硬链接降级方案：
// 目标已存在时 Link 失败，不会覆盖已有隔离证据。
func renameNoReplace(src, dst string) error {
	return renameNoReplaceFallback(src, dst)
}
