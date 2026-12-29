//go:build linux && !amd64 && !arm64

package agent

// renameNoReplace 其他 Linux 架构（未内置 renameat2 系统调用号）使用硬链接降级方案，
// 同样保证目标已存在时不覆盖。
func renameNoReplace(src, dst string) error {
	return renameNoReplaceFallback(src, dst)
}
