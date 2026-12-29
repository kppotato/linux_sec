package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// TestWALOversizedFileNotFullyRead 验证 P1-1：启动扫描前按文件大小判断，
// 超过 walMaxFileBytes 的异常文件不会被整体读入内存，直接标记 oversized 并隔离；
// 隔离阶段只按哈希上限限量读取（超出部分标记 sha256_incomplete）。
func TestWALOversizedFileNotFullyRead(t *testing.T) {
	oldHashMax := quarantineHashMaxBytes
	quarantineHashMaxBytes = 1024
	defer func() { quarantineHashMaxBytes = oldHashMax }()
	dir := filepath.Join(t.TempDir(), "wal")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "wal-0000000000000000009-000001-bigbigbig.json")
	if err := os.WriteFile(big, make([]byte, int(walMaxFileBytes)+4096), 0o600); err != nil {
		t.Fatal(err)
	}
	w := newEventWAL(dir)
	b := w.Backlog()
	if b.Oversized != 1 || b.Quarantined != 1 || b.Pending != 0 || b.Bytes != 0 {
		t.Fatalf("超大 WAL 文件应直接标记 oversized 并隔离: %+v", b)
	}
	if _, err := os.Stat(big); !os.IsNotExist(err) {
		t.Fatalf("超大文件应已移出活跃目录: %v", err)
	}
	qpath := filepath.Join(dir, "quarantine", filepath.Base(big))
	meta := readQuarantineMeta(t, qpath+".meta.json")
	if meta.Size != int64(walMaxFileBytes)+4096 || !strings.Contains(meta.Reason, "oversized") {
		t.Fatalf("隔离元数据应记录 oversized 与真实大小: %+v", meta)
	}
	// 哈希读取受单次上限约束：只读 1024 字节并标记不完整，有效哈希字节为 0，证明没有把 260KB 全部读入计算。
	if !meta.SHA256Incomplete || meta.SHA256Bytes != 0 || meta.SHA256ReadBytes != 1024 || meta.SHA256 != "" {
		t.Fatalf("超大文件哈希应限量读取并标记不完整: %+v", meta)
	}
}

// TestSpoolOversizedFileQuarantined 验证 P1-1：spool 校准扫描同样按单文件上限判断，不读取超大文件内容。
func TestSpoolOversizedFileQuarantined(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	big := filepath.Join(dir, "anomaly-big.json")
	if err := os.WriteFile(big, make([]byte, int(DefaultSpoolMaxFileBytes)+1024), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeO := SpoolOversized()
	st := spoolSnapshot(dir)
	if st.Pending != 0 || st.Bytes != 0 {
		t.Fatalf("超大 spool 文件不应计入待发送: %+v", st)
	}
	if SpoolOversized() <= beforeO || st.Quarantined == 0 {
		t.Fatalf("超大 spool 文件应计入 oversized 并隔离: %+v", st)
	}
	qpath := filepath.Join(dir, "quarantine", filepath.Base(big))
	meta := readQuarantineMeta(t, qpath+".meta.json")
	if meta.Size != int64(DefaultSpoolMaxFileBytes)+1024 || !strings.Contains(meta.Reason, "oversized") {
		t.Fatalf("spool 隔离元数据应记录 oversized: %+v", meta)
	}
}

// TestWALQuarantineRetryBudgetAndCursor 验证 P1-2：隔离重试与正常事件分页分开，
// 单轮最多重试 8 个异常文件、受哈希字节预算约束、独立游标轮转覆盖全部文件。
func TestWALQuarantineRetryBudgetAndCursor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const total = 20
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("wal-00000000000000000%02d-000001-%08x.json", i, i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{bad"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	blocker := blockQuarantineDir(t, dir)
	w := newEventWAL(dir)
	if b := w.Backlog(); b.Pending != total || b.Quarantined != 0 {
		t.Fatalf("隔离失败时 %d 个异常文件应全部保留索引: %+v", total, b)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	// 第一轮 Pending：最多重试 8 个。
	_ = w.Pending(0, nil)
	b := w.Backlog()
	if b.Quarantined != walQuarantineRetryPerRound || b.Pending != total-walQuarantineRetryPerRound {
		t.Fatalf("单轮隔离重试应受数量上限约束: quarantined=%d pending=%d", b.Quarantined, b.Pending)
	}
	// 继续调用直至全部处理（游标轮转覆盖）。
	for i := 0; i < 5 && w.Backlog().Pending > 0; i++ {
		_ = w.Pending(0, nil)
	}
	b = w.Backlog()
	if b.Pending != 0 || b.Quarantined != total {
		t.Fatalf("多次轮转后应覆盖全部异常文件: %+v", b)
	}
	// 哈希字节预算：3 个 600 字节文件、预算 1000 字节 → 单轮只处理 1 个。
	dir2 := filepath.Join(t.TempDir(), "wal2")
	if err := os.MkdirAll(dir2, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := []byte(strings.Repeat("z", 600))
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("wal-00000000000000000%d-000001-%08x.json", i, i)
		if err := os.WriteFile(filepath.Join(dir2, name), payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	blocker2 := blockQuarantineDir(t, dir2)
	w2 := newEventWAL(dir2)
	_ = w2.Backlog()
	if err := os.Remove(blocker2); err != nil {
		t.Fatal(err)
	}
	oldBudget := walQuarantineHashBudgetPerRound
	walQuarantineHashBudgetPerRound = 1000
	defer func() { walQuarantineHashBudgetPerRound = oldBudget }()
	_ = w2.Pending(0, nil)
	// 哈希预算不足时仍移动隔离（数量预算内），但超预算文件标记 sha256_incomplete。
	if b := w2.Backlog(); b.Quarantined != 3 || b.Pending != 0 {
		t.Fatalf("哈希预算不足仍应完成隔离移动: %+v", b)
	}
	incomplete := 0
	entries, err := os.ReadDir(filepath.Join(dir2, "quarantine"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".meta.json") {
			meta := readQuarantineMeta(t, filepath.Join(dir2, "quarantine", e.Name()))
			if meta.SHA256Incomplete {
				incomplete++
			}
		}
	}
	if incomplete < 2 {
		t.Fatalf("超哈希预算的文件应标记 sha256_incomplete，实际 %d/3", incomplete)
	}
}

// TestQuarantineNoReplaceAtomic 验证 P2：隔离移动不覆盖已有目标（含断开的符号链接），
// 并发隔离同名文件全部保留且内容不丢失。
func TestQuarantineNoReplaceAtomic(t *testing.T) {
	// 隔离冷却表是包级状态；其他用例可能已为同一文件系统设置冷却，测试必须自包含。
	resetQuarantineCooldowns()
	dir := t.TempDir()
	qdir := filepath.Join(dir, "quarantine")
	if err := os.MkdirAll(qdir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 直接验证 renameNoReplace：目标已存在时必须失败且不覆盖。
	src := filepath.Join(dir, "a.json")
	dst := filepath.Join(qdir, "a.json")
	if err := os.WriteFile(src, []byte("src"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("dst"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := renameNoReplace(src, dst); !os.IsExist(err) {
		t.Fatalf("目标已存在时 renameNoReplace 应返回存在错误: %v", err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "dst" {
		t.Fatalf("renameNoReplace 不得覆盖已有目标: %q", got)
	}
	// 断开的符号链接：Lstat 视为已存在，不得被当作空位覆盖。
	if runtime.GOOS != "windows" {
		link := filepath.Join(qdir, "dangling.json")
		if err := os.Symlink(filepath.Join(dir, "not-exist-target"), link); err != nil {
			t.Skipf("当前环境不支持符号链接: %v", err)
		}
		src2 := filepath.Join(dir, "dangling.json")
		if err := os.WriteFile(src2, []byte("new"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := quarantineFile("wal", src2, qdir, "dangling 测试", syncDirFn)
		if !res.Moved || res.Err != nil {
			t.Fatalf("断开符号链接存在时应使用唯一名称隔离: %+v", res)
		}
		if filepath.Clean(res.Path) == filepath.Clean(link) {
			t.Fatalf("不得覆盖断开的符号链接")
		}
		if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("已有符号链接应保留: fi=%v err=%v", fi, err)
		}
	}
	// 并发隔离：8 个同名源文件同时移入同一 quarantine 目录，全部保留且内容互不覆盖。
	const n = 8
	sem := make(chan struct{}, defaultBackgroundMaxInFlight)
	var wg sync.WaitGroup
	errs := make([]error, n)
	paths := make([]string, n)
	for i := 0; i < n; i++ {
		sub := filepath.Join(dir, fmt.Sprintf("src%d", i))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(sub, "same.json")
		if err := os.WriteFile(p, []byte(fmt.Sprintf("content-%d", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(i int, p string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := quarantineFile("wal", p, qdir, "并发测试", syncDirFn)
			if !res.Moved || res.Err != nil {
				errs[i] = fmt.Errorf("move failed: %+v", res)
				return
			}
			paths[i] = res.Path
		}(i, p)
	}
	wg.Wait()
	seen := map[string]bool{}
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("并发隔离失败: %v", errs[i])
		}
		if seen[paths[i]] {
			t.Fatalf("并发隔离产生了重复目标路径: %s", paths[i])
		}
		seen[paths[i]] = true
		got, err := os.ReadFile(paths[i])
		if err != nil {
			t.Fatalf("读取隔离文件失败: %v", err)
		}
		if string(got) != fmt.Sprintf("content-%d", i) {
			t.Fatalf("隔离文件内容被覆盖: path=%s got=%q", paths[i], got)
		}
	}
}
