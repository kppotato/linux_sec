//go:build windows

package agent

// fsyncDir Windows 不支持对目录句柄执行 FlushFileBuffers（会返回 Access is denied），
// NTFS 通过文件系统日志保证 rename 元数据的一致性；此处按平台语义视为成功。
// 故障注入测试仍可通过替换 syncDirFn 模拟目录同步失败。
func fsyncDir(dir string) error {
	return nil
}
