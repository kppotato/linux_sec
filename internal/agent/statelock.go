package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// stateDirLock 状态目录独占运行锁：同一 StateDir 只允许一个 Agent 进程运行，
// 避免两个进程同时读取相同序号、创建/覆盖 Pending Batch 或造成 Spool 状态不一致。
type stateDirLock struct {
	f    *os.File
	path string
}

func stateDirLockPath(stateDir string) string {
	return filepath.Join(stateDir, ".agent-state.lock")
}

// acquireStateDirLock 对状态目录获取非阻塞独占锁（Unix flock / Windows LockFileEx），
// 持有到进程退出（Release）。获取失败必须拒绝启动，不能继续读写共享状态文件。
func acquireStateDirLock(stateDir string) (*stateDirLock, error) {
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return nil, fmt.Errorf("创建状态目录失败: %w", err)
	}
	path := stateDirLockPath(stateDir)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开状态目录锁文件失败: %w", err)
	}
	if err := lockFileExclusive(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("状态目录 %s 已被其他 Agent 进程占用（获取独占运行锁失败，拒绝启动以避免状态文件相互覆盖）: %w", stateDir, err)
	}
	// 记录持有者信息，便于人工排查；写入失败不影响锁语义。
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(fmt.Sprintf("pid=%d started_at=%s\n", os.Getpid(), time.Now().Format(time.RFC3339))), 0)
	return &stateDirLock{f: f, path: path}, nil
}

func (l *stateDirLock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	unlockErr := unlockFile(l.f)
	closeErr := l.f.Close()
	l.f = nil
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
