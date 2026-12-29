package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// TestDrainSpoolBudgetCoversUnmarshalFailure 验证 P1-1：合法 JSON 但业务结构解析失败的 spool 文件
// 同样受单轮隔离数量与哈希预算约束，且正常报告仍能继续补发。
func TestDrainSpoolBudgetCoversUnmarshalFailure(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	spool := filepath.Join(dir, "spool")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	opt := Options{Server: srv.URL, Token: "tok", Timeout: 5 * time.Second, SpoolDir: spool}
	const bad = 100
	for i := 0; i < bad; i++ {
		name := "incident-bad-" + pad3(i) + ".json"
		if _, err := spoolWriteMeta(spool, name[:len(name)-5]+"-", spoolMetadata{
			EventID: "bad-" + pad3(i), Severity: "high", EventType: "incident",
		}, []byte(`{"nodes":"not-an-array"}`), true, 0); err != nil {
			t.Fatal(err)
		}
	}
	// 一个合法报告（排序在 bad 之后）：预算耗尽时仍应继续补发成功。
	good := &model.IncidentReport{AgentID: "a", SentAt: time.Now(), Nodes: []model.IntrusionNode{{IncidentID: "inc-good"}}}
	if _, err := spoolIncidents(spool, good); err != nil {
		t.Fatal(err)
	}
	// 重命名确保合法报告排在异常文件之后（同一排序前缀内按文件名排序）。
	entries, err := os.ReadDir(spool)
	if err != nil {
		t.Fatal(err)
	}
	var goodPath string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "incident-") && !strings.HasPrefix(e.Name(), "incident-bad-") {
			goodPath = filepath.Join(spool, e.Name())
		}
	}
	if goodPath == "" {
		t.Fatal("未找到合法报告文件")
	}
	// 重新校准索引，使新增文件进入容量统计。
	resetSpoolIndexes()
	oldBudget := spoolQuarantineHashBudgetPerRound
	spoolQuarantineHashBudgetPerRound = 60
	defer func() { spoolQuarantineHashBudgetPerRound = oldBudget }()
	beforeQ := SpoolQuarantined()
	sent, _ := drainSpoolWithAck(context.Background(), opt, 0)
	if sent != 1 {
		t.Fatalf("异常文件隔离预算耗尽时正常报告仍应补发成功: sent=%d", sent)
	}
	if got := SpoolQuarantined() - beforeQ; got != spoolQuarantinePerRound {
		t.Fatalf("单轮最多隔离 %d 个解析失败文件，实际 %d", spoolQuarantinePerRound, got)
	}
	// 校验本轮隔离哈希总读取量不超过预算。
	var hashBytes int64
	qEntries, err := os.ReadDir(filepath.Join(spool, "quarantine"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range qEntries {
		if strings.HasSuffix(e.Name(), ".meta.json") {
			meta := readQuarantineMeta(t, filepath.Join(spool, "quarantine", e.Name()))
			hashBytes += meta.SHA256Bytes
		}
	}
	if hashBytes > 60 {
		t.Fatalf("单轮隔离哈希读取总量应受预算约束: %d > 60", hashBytes)
	}
	// 剩余异常文件保留在 spool 中等待后续轮次。
	st := spoolSnapshot(spool)
	if st.Pending != bad-spoolQuarantinePerRound {
		t.Fatalf("超预算异常文件应保留待后续轮次: pending=%d", st.Pending)
	}
}

func pad3(i int) string {
	s := "000" + itoa64(int64(i))
	return s[len(s)-3:]
}

// TestQuarantineSymlinkDoesNotFollowTarget 验证 P1-2：符号链接只移动链接本身，
// 不跟随、不读取链接指向的目标文件内容。
func TestQuarantineSymlinkDoesNotFollowTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 符号链接需要特权，跳过")
	}
	dir := filepath.Join(t.TempDir(), "wal")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(target, []byte("SECRET-CONTENT"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "wal-0000000000000000001-000001-aabbccdd.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("当前环境不支持符号链接: %v", err)
	}
	w := newEventWAL(dir)
	b := w.Backlog()
	if b.Quarantined != 1 || b.Pending != 0 {
		t.Fatalf("符号链接应被隔离: %+v", b)
	}
	qlink := filepath.Join(dir, "quarantine", filepath.Base(link))
	fi, err := os.Lstat(qlink)
	if err != nil {
		t.Fatalf("隔离目录应保留符号链接本身: %v", err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("隔离物应为符号链接本身而非目标文件: %v", fi.Mode())
	}
	meta := readQuarantineMeta(t, qlink+".meta.json")
	if meta.FileType != "symlink" || meta.SHA256 != "" || !meta.SHA256Incomplete || meta.SHA256Bytes != 0 {
		t.Fatalf("符号链接不应读取/哈希目标内容: %+v", meta)
	}
	if got, _ := os.ReadFile(target); string(got) != "SECRET-CONTENT" {
		t.Fatalf("目标文件不应被修改: %q", got)
	}
}

// TestQuarantineMetaNotOverwritten 验证 P2-1：隔离目标名同时避开数据文件、.meta.json 与 .tmp；
// 已存在的元数据绝不被覆盖。
func TestQuarantineMetaNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	qdir := filepath.Join(dir, "quarantine")
	if err := os.MkdirAll(qdir, 0o755); err != nil {
		t.Fatal(err)
	}
	oldMeta := filepath.Join(qdir, "same.json.meta.json")
	if err := os.WriteFile(oldMeta, []byte(`{"old":"meta"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "same.json")
	if err := os.WriteFile(src, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := quarantineFile("wal", src, qdir, "元数据冲突测试", syncDirFn)
	if !res.Moved || res.Err != nil {
		t.Fatalf("存在同名 .meta.json 时应使用唯一名称完成隔离: %+v", res)
	}
	if filepath.Clean(res.Path) == filepath.Clean(filepath.Join(qdir, "same.json")) {
		t.Fatalf("数据文件名应避开已存在元数据的目标名")
	}
	if got, _ := os.ReadFile(oldMeta); string(got) != `{"old":"meta"}` {
		t.Fatalf("已有元数据不得被覆盖: %q", got)
	}
	if _, err := os.Stat(res.Path + ".meta.json"); err != nil {
		t.Fatalf("新隔离文件应生成自己的元数据: %v", err)
	}
}

// TestQuarantineUnsupportedCooldownAndHealth 验证 P2-2：文件系统不支持原子 no-replace 时
// 隔离失败保留源文件、计数告警并进入冷却，避免每轮无意义重试。
func TestQuarantineUnsupportedCooldownAndHealth(t *testing.T) {
	oldCount := atomic.SwapInt64(&quarantineUnsupportedCount, 0)
	oldUntil := atomic.SwapInt64(&quarantineUnsupportedUntil, 0)
	defer func() {
		atomic.StoreInt64(&quarantineUnsupportedCount, oldCount)
		atomic.StoreInt64(&quarantineUnsupportedUntil, oldUntil)
	}()
	dir := t.TempDir()
	src := filepath.Join(dir, "wal-x.json")
	if err := os.WriteFile(src, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	origFn := renameNoReplaceFn
	renameNoReplaceFn = func(string, string) error { return errNoAtomicMoveUnsupported }
	defer func() { renameNoReplaceFn = origFn }()
	res := quarantineFile("wal", src, filepath.Join(dir, "quarantine"), "不支持测试", syncDirFn)
	if res.Moved || res.Err == nil || !errors.Is(res.Err, errNoAtomicMoveUnsupported) {
		t.Fatalf("不支持原子移动应隔离失败并保留源文件: %+v", res)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("源文件应保留: %v", err)
	}
	if QuarantineAtomicMoveUnsupported() != 1 {
		t.Fatalf("应计入隔离能力不可用次数: %d", QuarantineAtomicMoveUnsupported())
	}
	// 冷却期内直接跳过，不重复尝试磁盘操作、不增加计数。
	calls := 0
	renameNoReplaceFn = func(string, string) error { calls++; return errNoAtomicMoveUnsupported }
	res2 := quarantineFile("wal", src, filepath.Join(dir, "quarantine"), "冷却测试", syncDirFn)
	if res2.Moved || res2.Err != nil || calls != 0 {
		t.Fatalf("冷却期内应跳过隔离尝试: res=%+v calls=%d", res2, calls)
	}
	if QuarantineAtomicMoveUnsupported() != 1 {
		t.Fatalf("冷却期内不应重复计数: %d", QuarantineAtomicMoveUnsupported())
	}
	// 健康原因与可信度：隔离能力不可用应进入 health_reasons。
	cs := &model.CollectStatus{
		ProcessSource: model.SourceStatus{State: "ok"},
		FileSource:    model.SourceStatus{State: "ok"},
		NetworkSource: model.SourceStatus{State: "ok"},
		AuditSource:   model.SourceStatus{State: "ok"},
	}
	perf := &model.PerfStatus{Mode: string(ModeNormal), QuarantineAtomicMoveUnsupported: 1}
	health, reasons := EvaluateCollectHealth(cs, perf, false, false)
	if health != model.HealthPartial || !strings.Contains(strings.Join(reasons, "；"), "no-replace") {
		t.Fatalf("隔离能力不可用应进入健康告警: health=%s reasons=%v", health, reasons)
	}
}

// TestFallbackUnsupportedWhenLinkFails 验证降级移动在无法硬链接时返回"不支持"错误而不是覆盖风险 Rename。
func TestFallbackUnsupportedWhenLinkFails(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "srcdir")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "dst")
	err := renameNoReplaceFallback(srcDir, dst)
	if err == nil || !errors.Is(err, errNoAtomicMoveUnsupported) {
		t.Fatalf("无法硬链接时应返回不支持原子移动错误: %v", err)
	}
	if _, statErr := os.Stat(srcDir); statErr != nil {
		t.Fatalf("失败时源应保留: %v", statErr)
	}
}
