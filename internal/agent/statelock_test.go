package agent

import "testing"

func TestStateDirLockExclusive(t *testing.T) {
	dir := t.TempDir()
	l1, err := acquireStateDirLock(dir)
	if err != nil {
		t.Fatalf("首次获取状态目录锁失败: %v", err)
	}
	if l2, err := acquireStateDirLock(dir); err == nil {
		_ = l2.Release()
		_ = l1.Release()
		t.Fatal("同一状态目录第二次获取独占锁必须失败")
	}
	if err := l1.Release(); err != nil {
		t.Fatalf("释放状态目录锁失败: %v", err)
	}
	l3, err := acquireStateDirLock(dir)
	if err != nil {
		t.Fatalf("释放后应可重新获取锁: %v", err)
	}
	if err := l3.Release(); err != nil {
		t.Fatal(err)
	}
}
