//go:build !unix

package behavior

import "os"

// fileIdentity 非 Unix 平台不支持 inode/device 识别（仅用于测试环境编译）。
func fileIdentity(fi os.FileInfo) (dev, ino uint64) {
	return 0, 0
}
