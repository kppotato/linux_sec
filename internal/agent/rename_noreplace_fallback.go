package agent

import (
	"errors"
	"fmt"
	"os"
)

// removeFileFn 删除文件操作（测试可注入"删除源文件失败"验证回滚逻辑）。
var removeFileFn = os.Remove

// renameNoReplaceFallback 原子 no-replace 移动降级方案：
//   - 优先硬链接：目标已存在时 Link 失败，天然不覆盖；成功后删除源文件；
//   - 删除源文件失败时回滚刚创建的隔离副本，避免源文件与隔离副本同时存在导致反复产生隔离副本；
//   - 文件系统不支持硬链接时直接返回错误（Moved=false，源文件保留并告警），
//     绝不退回存在覆盖风险的 os.Rename（Windows 上 os.Rename 会覆盖已存在目标）。
func renameNoReplaceFallback(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		if err := removeFileFn(src); err != nil {
			if rerr := removeFileFn(dst); rerr != nil {
				return fmt.Errorf("硬链接已创建但删除源文件失败(%v)，回滚隔离副本也失败(%v)", err, rerr)
			}
			return fmt.Errorf("硬链接已创建但删除源文件失败，已回滚隔离副本: %w", err)
		}
		return nil
	} else if os.IsExist(err) {
		return err
	}
	if _, err := os.Lstat(dst); err == nil {
		return os.ErrExist
	} else if !os.IsNotExist(err) {
		return err
	}
	return errors.New("文件系统不支持硬链接，无法保证原子 no-replace 隔离移动（保留源文件不覆盖）")
}
