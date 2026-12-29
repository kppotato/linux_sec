package agent

import "errors"

// syncDirFn 可替换的目录同步实现：生产环境为 syncDir，测试可注入故障模拟目录 fsync 失败。
var syncDirFn = syncDir

// syncDir 对目录执行 fsync，确保 rename/创建结果在断电或崩溃后仍然可见。
// 失败必须返回给调用方（WAL/spool 不得在目录未同步成功时向调用方声明持久化成功）。
func syncDir(dir string) error {
	if dir == "" {
		return errors.New("syncDir: 目录为空")
	}
	return fsyncDir(dir)
}
