//go:build windows

package server

import "os"

// dirSyncDefault Windows 不支持对目录句柄 FlushFileBuffers（Access is denied），
// 生产环境仅部署 Linux；此处按平台语义返回 nil，测试可通过 persistHooks 注入故障。
func dirSyncDefault(d *os.File) error { return nil }
