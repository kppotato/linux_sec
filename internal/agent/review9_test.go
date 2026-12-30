package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// withBackgroundMode 测试辅助：临时设置统一后台调度器模式并恢复。
func withBackgroundMode(t *testing.T, mode MonitorMode) {
	t.Helper()
	prev := defaultBackground.Mode()
	defaultBackground.SetMode(mode)
	t.Cleanup(func() {
		defaultBackground.SetMode(prev)
	})
}

// TestOpenNoFollowWindowsReparsePoint 验证 P1-1：Windows 原生 CreateFile 不跟随 reparse point，
// 打开后通过文件句柄校验属性，拒绝符号链接/junction。
func TestOpenNoFollowWindowsReparsePoint(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows 原生安全打开测试")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("当前 Windows 环境不支持创建符号链接: %v", err)
	}
	if _, err := openNoFollow(link); err == nil {
		t.Fatal("openNoFollow 应拒绝 reparse point / 符号链接")
	}
	// 并发将普通文件替换为符号链接：隔离流程不得读取链接目标内容。
	f, err := os.Create(link)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	go func() {
		time.Sleep(2 * time.Millisecond)
		_ = os.Remove(link)
		_ = os.Symlink(target, link)
	}()
	res := quarantineFile("wal", link, filepath.Join(dir, "quarantine"), "并发替换测试", syncDirFn)
	if got, _ := os.ReadFile(target); string(got) != "SECRET" {
		t.Fatalf("目标文件不应被修改: %q", got)
	}
	if res.Moved && res.Path != "" {
		meta := readQuarantineMeta(t, res.Path+".meta.json")
		if meta.SHA256 != "" || !meta.SHA256Incomplete {
			t.Fatalf("符号链接不应读取目标内容: %+v", meta)
		}
	}
}

// TestQuarantineCooldownPerFilesystem 验证 P1-3：隔离冷却按文件系统维度生效，
// 一个文件系统不支持原子移动不影响其他文件系统上的正常隔离。
func TestQuarantineCooldownPerFilesystem(t *testing.T) {
	oldFn := fsKeyFn
	oldRename := renameNoReplaceFn
	oldCount := atomic.SwapInt64(&quarantineUnsupportedCount, 0)
	resetQuarantineCooldowns()
	defer func() {
		fsKeyFn = oldFn
		renameNoReplaceFn = oldRename
		atomic.StoreInt64(&quarantineUnsupportedCount, oldCount)
		resetQuarantineCooldowns()
	}()
	fsKeyFn = func(dir string) string {
		if strings.Contains(dir, "fsA") {
			return "test-fs-A"
		}
		return "test-fs-B"
	}
	root := t.TempDir()
	dirA := filepath.Join(root, "fsA")
	dirB := filepath.Join(root, "fsB")
	for _, d := range []string{dirA, dirB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	srcA := filepath.Join(dirA, "bad-a.json")
	srcB := filepath.Join(dirB, "bad-b.json")
	if err := os.WriteFile(srcA, []byte("{brokenA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcB, []byte("{brokenB"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 仅 fsA 不支持原子移动。
	renameNoReplaceFn = func(src, dst string) error {
		if strings.Contains(src, "fsA") {
			return errNoAtomicMoveUnsupported
		}
		return renameNoReplace(src, dst)
	}
	resA := quarantineFile("wal", srcA, filepath.Join(dirA, "quarantine"), "fsA 不支持", syncDirFn)
	if resA.Moved || resA.Err == nil || !errors.Is(resA.Err, errNoAtomicMoveUnsupported) {
		t.Fatalf("fsA 应隔离失败并保留原文件: %+v", resA)
	}
	if QuarantineAtomicMoveUnsupported() != 1 {
		t.Fatalf("应记录一次不支持原子移动: %d", QuarantineAtomicMoveUnsupported())
	}
	// fsB 不受影响，应成功隔离。
	resB := quarantineFile("wal", srcB, filepath.Join(dirB, "quarantine"), "fsB 正常", syncDirFn)
	if !resB.Moved || resB.Err != nil {
		t.Fatalf("fsB 应正常隔离，不被 fsA 冷却影响: %+v", resB)
	}
	// fsA 冷却期内不再尝试移动；fsB 仍可继续。
	callsA := 0
	renameNoReplaceFn = func(src, dst string) error {
		if strings.Contains(src, "fsA") {
			callsA++
			return errNoAtomicMoveUnsupported
		}
		return renameNoReplace(src, dst)
	}
	srcA2 := filepath.Join(dirA, "bad-a2.json")
	srcB2 := filepath.Join(dirB, "bad-b2.json")
	_ = os.WriteFile(srcA2, []byte("{brokenA2"), 0o600)
	_ = os.WriteFile(srcB2, []byte("{brokenB2"), 0o600)
	resA2 := quarantineFile("wal", srcA2, filepath.Join(dirA, "quarantine"), "fsA 冷却", syncDirFn)
	resB2 := quarantineFile("wal", srcB2, filepath.Join(dirB, "quarantine"), "fsB 继续", syncDirFn)
	if callsA != 0 || resA2.Moved || resA2.Err != nil {
		t.Fatalf("fsA 冷却期应跳过移动: calls=%d res=%+v", callsA, resA2)
	}
	if !resB2.Moved || resB2.Err != nil {
		t.Fatalf("fsB 不应被 fsA 冷却阻塞: %+v", resB2)
	}
}

// TestClassifyMoveError 验证失败分类：区分不支持/权限/只读/跨设备/I/O 错误。
func TestClassifyMoveError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"unsupported", errNoAtomicMoveUnsupported, moveErrUnsupported},
		{"permission", &os.PathError{Op: "rename", Path: "x", Err: syscall.EACCES}, moveErrPermission},
		{"io", &os.PathError{Op: "rename", Path: "x", Err: syscall.EIO}, moveErrIO},
		{"other", errors.New("boom"), moveErrOther},
	}
	if runtime.GOOS != "windows" {
		cases = append(cases,
			struct {
				name string
				err  error
				want string
			}{"readonly", &os.PathError{Op: "rename", Path: "x", Err: syscall.EROFS}, moveErrReadOnly},
			struct {
				name string
				err  error
				want string
			}{"cross_device", &os.PathError{Op: "rename", Path: "x", Err: syscall.EXDEV}, moveErrCrossDevice},
		)
	}
	for _, tc := range cases {
		if got := classifyMoveError(tc.err); got != tc.want {
			t.Errorf("%s: classifyMoveError=%q want %q", tc.name, got, tc.want)
		}
	}
}

// TestHashBudgetBoundaryAndCumulative 验证哈希预算统计精确性与多文件累计预算：
// 不再多读 1 字节；实际读取字节计入预算，有效哈希字节与读取字节分离；预算耗尽仍安全隔离并标记不完整。
func TestHashBudgetBoundaryAndCumulative(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "exact.json")
	payload := []byte("12345678")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	hash, readBytes, validBytes, incomplete, err := hashFileLimited(src, int64(len(payload)))
	if err != nil || incomplete || readBytes != 8 || validBytes != 8 || hash != sha256Hex(payload) {
		t.Fatalf("恰好等于上限应得到完整哈希且不多读: hash=%q read=%d valid=%d incomplete=%v err=%v",
			hash, readBytes, validBytes, incomplete, err)
	}
	// 多文件累计哈希预算：总读取量严格 <= 40 字节，仍移动全部文件并标记 sha256_incomplete。
	qdir := filepath.Join(dir, "quarantine")
	budget := newQuarantineBudget(10, 40)
	for i := 0; i < 8; i++ {
		p := filepath.Join(dir, fmt.Sprintf("bad-%d.json", i))
		if err := os.WriteFile(p, []byte(strings.Repeat("x", 20)), 0o600); err != nil {
			t.Fatal(err)
		}
		res := quarantineFileLimit("wal", p, qdir, "累计预算测试", syncDirFn, budget.hashLimit())
		if !res.Moved || res.Err != nil {
			t.Fatalf("哈希预算不足仍应安全隔离: %+v", res)
		}
		budget.spend(res.HashReadBytes)
	}
	if budget.HashBytes > 40 {
		t.Fatalf("累计哈希读取预算超限: %d > 40", budget.HashBytes)
	}
	if budget.Files != 8 {
		t.Fatalf("应累计 8 次隔离: %d", budget.Files)
	}
	entries, err := os.ReadDir(qdir)
	if err != nil {
		t.Fatal(err)
	}
	var totalRead, totalValid int64
	incompleteCount := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".meta.json") {
			continue
		}
		m := readQuarantineMeta(t, filepath.Join(qdir, e.Name()))
		totalRead += m.SHA256ReadBytes
		totalValid += m.SHA256Bytes
		if m.SHA256Incomplete {
			incompleteCount++
		}
	}
	if totalRead != budget.HashBytes || totalRead > 40 || incompleteCount == 0 || totalValid > totalRead {
		t.Fatalf("元数据应准确记录读取/有效哈希字节: read=%d valid=%d incomplete=%d budget=%d",
			totalRead, totalValid, incompleteCount, budget.HashBytes)
	}
}

// TestUnifiedBackgroundScheduling 验证统一资源调度：
// NORMAL 全量；PRESSURE 缩减预算、延迟非紧急校准/清理；CRITICAL 暂停非关键任务但保留核心采集与高危持久化。
func TestUnifiedBackgroundScheduling(t *testing.T) {
	withBackgroundMode(t, ModeNormal)
	if !defaultBackground.Allow(bgTaskDeepScan) || !defaultBackground.Allow(bgTaskQuarantine) ||
		!defaultBackground.Allow(bgTaskSpoolCalibration) || !defaultBackground.Allow(bgTaskNonUrgentCleanup) {
		t.Fatal("NORMAL 应允许全部后台任务")
	}
	files, hash := newQuarantineBudget(8, 8<<20).MaxFiles, newQuarantineBudget(8, 8<<20).MaxHashBytes
	if files != 8 || hash != 8<<20 {
		t.Fatalf("NORMAL 预算不应缩放: files=%d hash=%d", files, hash)
	}
	defaultBackground.SetMode(ModePressure)
	if !defaultBackground.Allow(bgTaskCriticalPersist) || !defaultBackground.Allow(bgTaskAuditPoll) ||
		!defaultBackground.Allow(bgTaskDeepScan) || !defaultBackground.Allow(bgTaskQuarantine) {
		t.Fatal("PRESSURE 必须保留核心采集、高危持久化与受控深检/隔离")
	}
	if defaultBackground.Allow(bgTaskSpoolCalibration) || defaultBackground.Allow(bgTaskNonUrgentCleanup) {
		t.Fatal("PRESSURE 应延迟非紧急校准与清理")
	}
	b := newQuarantineBudget(8, 8<<20)
	if b.MaxFiles != 4 || b.MaxHashBytes != 2<<20 {
		t.Fatalf("PRESSURE 隔离预算应缩放为 4 文件 / 2MB 哈希: %+v", b)
	}
	defaultBackground.SetMode(ModeCritical)
	for _, task := range []backgroundTask{bgTaskDeepScan, bgTaskQuarantine, bgTaskSpoolCalibration, bgTaskNonUrgentCleanup} {
		if defaultBackground.Allow(task) {
			t.Fatalf("CRITICAL 应暂停非关键任务 %s", task)
		}
	}
	if !defaultBackground.Allow(bgTaskCriticalPersist) || !defaultBackground.Allow(bgTaskAuditPoll) {
		t.Fatal("CRITICAL 必须保留核心审计采集与高危持久化")
	}
	if l, ok := defaultBackground.Reserve(bgTaskCriticalPersist, 1, 1<<20, 1000); !ok || l.ReserveRead(1<<20) != 1<<20 {
		t.Fatal("高危持久化不受后台读取 I/O 预算限制")
	}
	if pb := newQuarantineBudget(8, 8<<20); !pb.Paused || pb.allowFile() {
		t.Fatalf("CRITICAL 隔离预算应为暂停态: %+v", pb)
	}
	// 验证原始证据在 CRITICAL 下不被删除。
	dir := t.TempDir()
	src := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(src, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := quarantineFile("wal", src, filepath.Join(dir, "quarantine"), "CRITICAL 暂停", syncDirFn)
	if res.Moved || res.NotFound || res.Err != nil {
		t.Fatalf("CRITICAL 应跳过隔离并保留原文件: %+v", res)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("原始证据必须保留: %v", err)
	}
}

// TestBackgroundIOBudgetPerRound 验证单轮后台 I/O 预算限制目录条目、读取字节与耗时，并按模式缩减。
func TestBackgroundIOBudgetPerRound(t *testing.T) {
	withBackgroundMode(t, ModeNormal)
	s := &backgroundScheduler{
		mode:            ModeNormal,
		roundAt:         time.Now(),
		roundWindow:     time.Minute,
		maxRoundEntries: 10,
		maxRoundRead:    100,
		maxRoundMS:      1000,
	}
	l1, ok := s.Reserve(bgTaskQuarantine, 10, 100, 1000)
	if !ok {
		t.Fatal("单轮预算应允许满额预留")
	}
	if _, ok := s.Reserve(bgTaskQuarantine, 1, 0, 0); ok {
		t.Fatal("条目预算耗尽后应拒绝新任务")
	}
	l1.Settle(40, 50*time.Millisecond) // 按真实读取量结算，释放未用 60 字节与 950ms
	if _, ok := s.Reserve(bgTaskQuarantine, 0, 61, 0); ok {
		t.Fatal("结算后不得突破读取字节预算")
	}
	l2, ok := s.Reserve(bgTaskQuarantine, 0, 60, 950)
	if !ok {
		t.Fatal("结算释放未用额度后应允许继续预留")
	}
	l2.Release() // 失败取消释放全部预留
	s.BeginRound()
	s.SetMode(ModePressure)
	if _, ok := s.Reserve(bgTaskQuarantine, 3, 0, 0); ok {
		t.Fatal("PRESSURE 下条目预算应缩减为 1/4")
	}
	l3, ok := s.Reserve(bgTaskQuarantine, 1, 25, 200)
	if !ok {
		t.Fatal("PRESSURE 下应按缩减后的预算允许任务")
	}
	l3.Settle(12, 5*time.Millisecond)
	_, _, readBytes, durMS := s.Stats()
	if readBytes < 52 || durMS < 55 {
		t.Fatalf("后台 I/O 统计异常: read=%d dur=%d", readBytes, durMS)
	}
}

// TestQuarantine10000CorruptFilesBoundedRecovery 压力测试：10000 个异常文件按有界预算逐轮恢复，
// 不一次性占满内存/CPU；设置 SENTINEL_STRESS=1 启用（避免常规 CI 长时间等待）。
func TestQuarantine10000CorruptFilesBoundedRecovery(t *testing.T) {
	if os.Getenv("SENTINEL_STRESS") == "" {
		t.Skip("设置 SENTINEL_STRESS=1 运行 10000 异常文件恢复压力测试")
	}
	withBackgroundMode(t, ModeNormal)
	const total = 10000
	dir := filepath.Join(t.TempDir(), "wal")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("wal-%019d-000001-bad.json", i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	w := newEventWAL(dir)
	rounds := 0
	first := w.Backlog()
	for first.Pending > 0 && rounds < 3000 {
		w.Pending(0, nil)
		rounds++
		first = w.Backlog()
	}
	b := w.Backlog()
	if b.Pending != 0 || b.Quarantined != total {
		t.Fatalf("10000 异常文件未全部恢复: %+v rounds=%d", b, rounds)
	}
	// 记录资源管理器采样，确保 Agent CPU/RSS 与后台 I/O 统计可用。
	rm := NewResourceManager(fsutil.NewRoot(""), DefaultResourceLimits(), true)
	perf := rm.Sample(time.Now(), 0, 0, 0, 0, 0, 10*time.Millisecond, 0, 0)
	if perf == nil || perf.Mode == "" {
		t.Fatalf("资源统计不可用: %+v", perf)
	}
	if runtime.GOOS != "windows" && perf.AgentMemoryRSSBytes <= 0 {
		t.Fatalf("Linux 应可读取 Agent RSS: %+v", perf)
	}
	_, readBytes, _ := QuarantineIOStats()
	t.Logf("10000 异常文件恢复完成: rounds=%d elapsed=%s quarantine_read=%d rss=%d MiB",
		rounds, time.Since(start), readBytes, perf.AgentMemoryRSSBytes>>20)
}

// TestConcurrentWritePressureWithBackgroundBudget 模拟 MySQL/Nginx 持续写入压力下的 Agent 后台处理：
// 并发持续的 WAL/spool 写入与心跳采样同时进行，验证无数据竞争、无静默丢弃、后台预算生效。
func TestConcurrentWritePressureWithBackgroundBudget(t *testing.T) {
	withBackgroundMode(t, ModeNormal)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"ack":"durable"}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	wal := newEventWAL(filepath.Join(dir, "wal"))
	spoolDir := filepath.Join(dir, "spool")
	opt := Options{Server: srv.URL, Token: "tok", Timeout: 2 * time.Second, SpoolDir: spoolDir}

	const writers = 4
	const perWriter = 25
	errCh := make(chan error, writers)
	for w := 0; w < writers; w++ {
		go func(id int) {
			for i := 0; i < perWriter; i++ {
				ev := model.BehaviorEvent{
					Time:     time.Now().UTC(),
					Rule:     "BH-PRESSURE",
					Severity: model.High,
					Target:   fmt.Sprintf("writer-%d-item-%d", id, i),
					Detail:   "concurrency pressure",
				}
				if n, err := wal.WriteBatch([]model.BehaviorEvent{ev}); err != nil || n != 1 {
					if err == nil {
						err = fmt.Errorf("WAL 仅持久化 %d 条", n)
					}
					errCh <- err
					return
				}
				if _, err := spoolIncidents(spoolDir, &model.IncidentReport{
					AgentID: "stress", SentAt: time.Now(),
					AgentInstanceID: fmt.Sprintf("stress-%d-%d", id, i), BatchSeq: 1,
					Nodes: []model.IntrusionNode{{IncidentID: fmt.Sprintf("inc-%d-%d", id, i)}},
				}); err != nil {
					errCh <- err
					return
				}
			}
			errCh <- nil
		}(w)
	}
	rm := NewResourceManager(nil, DefaultResourceLimits(), true)
	for i := 0; i < 10; i++ {
		defaultBackground.BeginRound()
		_ = rm.Sample(time.Now(), 0, 0, 0, 0, 0, 5*time.Millisecond, 10, 0)
		_, _ = drainSpoolWithAck(context.Background(), opt, 8)
		time.Sleep(2 * time.Millisecond)
	}
	for i := 0; i < writers; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("并发写入失败: %v", err)
		}
	}
	// 最后完整补发与 WAL 消费，确认没有事件静默丢失。
	_, _ = drainSpoolWithAck(context.Background(), opt, writers*perWriter+10)
	pending := wal.Pending(0, nil)
	if len(pending) != writers*perWriter {
		t.Fatalf("WAL 高危事件不应丢失: got=%d want=%d", len(pending), writers*perWriter)
	}
}
