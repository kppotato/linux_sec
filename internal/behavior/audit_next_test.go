package behavior

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func appendAudit(t *testing.T, path, content string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

func newEOESeededTailer(t *testing.T, logPath string, cfg AuditAssemblyConfig) *AuditTailer {
	t.Helper()
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := NewAuditTailerWithConfig(logPath, cfg)
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatal(err)
	}
	tailer.Commit()
	appendAudit(t, logPath, "type=EOE msg=audit(1700000000.000:1):\n")
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatal(err)
	}
	tailer.Commit()
	return tailer
}

func TestAuditSplitSyscallPathAndDelayedEOE(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	tailer := newEOESeededTailer(t, logPath, DefaultAuditAssemblyConfig())

	syscallLine := "type=SYSCALL msg=audit(1700000000.300:100): arch=c000003e syscall=257 success=yes exit=3 a0=0 a1=0 a2=2 a3=0 items=1 ppid=1 pid=998 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"nginx\" exe=\"/usr/sbin/nginx\" key=\"sentinel_file\"\n"
	pathLine := "type=PATH msg=audit(1700000000.300:100): item=0 name=\"/etc/shadow\" inode=1 dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL\n"
	eoeLine := "type=EOE msg=audit(1700000000.300:100):\n"

	appendAudit(t, logPath, syscallLine)
	_, files, _, err := tailer.Poll()
	if err != nil || len(files) != 0 {
		t.Fatalf("仅 SYSCALL 不应输出: files=%+v err=%v", files, err)
	}
	appendAudit(t, logPath, pathLine)
	_, files, _, err = tailer.Poll()
	if err != nil || len(files) != 0 {
		t.Fatalf("SYSCALL 与 PATH 分属不同批次且 EOE 未到，不应输出: files=%+v err=%v", files, err)
	}
	appendAudit(t, logPath, eoeLine)
	_, files, _, err = tailer.Poll()
	if err != nil || len(files) != 1 || files[0].Path != "/etc/shadow" {
		t.Fatalf("EOE 延迟到达后应输出完整事件: files=%+v err=%v", files, err)
	}
	offs := tailer.EventOffsets()
	if len(offs) == 0 {
		t.Fatalf("应记录事件结束偏移用于按事件提交游标")
	}
}

func TestAuditIncompleteLastLineWaitsForNextPoll(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	tailer := newEOESeededTailer(t, logPath, DefaultAuditAssemblyConfig())
	full := "type=SYSCALL msg=audit(1700000000.400:200): arch=c000003e syscall=257 success=yes exit=3 a0=0 a1=0 a2=2 a3=0 items=1 ppid=1 pid=998 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"nginx\" exe=\"/usr/sbin/nginx\" key=\"sentinel_file\"\n"
	appendAudit(t, logPath, full[:len(full)/2])
	_, _, _, err := tailer.Poll()
	if err != nil {
		t.Fatal(err)
	}
	appendAudit(t, logPath, full[len(full)/2:])
	appendAudit(t, logPath, "type=PATH msg=audit(1700000000.400:200): item=0 name=\"/etc/cron.d/x\" inode=1 dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL\n")
	appendAudit(t, logPath, "type=EOE msg=audit(1700000000.400:200):\n")
	_, files, _, err := tailer.Poll()
	if err != nil || len(files) != 1 || files[0].Path != "/etc/cron.d/x" {
		t.Fatalf("末尾半行补齐后应正确解析完整事件: files=%+v err=%v", files, err)
	}
}

func TestAuditLongLineSkippedWithStats(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	cfg := DefaultAuditAssemblyConfig()
	cfg.MaxBytesPerPoll = 1024
	tailer := newEOESeededTailer(t, logPath, cfg)
	longLine := "type=SYSCALL msg=audit(1700000000.500:300): " + strings.Repeat("A", 4096) + "\n"
	valid := "type=EOE msg=audit(1700000000.500:301):\n"
	appendAudit(t, logPath, longLine+valid)
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatal(err)
	}
	stats := tailer.AssemblyStats()
	if stats.SkippedLines == 0 || stats.SkippedBytes == 0 || tailer.LostBytes() == 0 {
		t.Fatalf("超长行应统计跳过行数/字节数: stats=%+v lost=%d", stats, tailer.LostBytes())
	}
}

func TestAuditPendingTTLMarksIncomplete(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	cfg := DefaultAuditAssemblyConfig()
	cfg.PendingTTL = 50 * time.Millisecond
	tailer := newEOESeededTailer(t, logPath, cfg)
	line := "type=SYSCALL msg=audit(1700000000.600:400): arch=c000003e syscall=257 success=yes exit=3 a0=0 a1=0 a2=2 a3=0 items=1 ppid=1 pid=998 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"nginx\" exe=\"/usr/sbin/nginx\" key=\"sentinel_file\"\n"
	appendAudit(t, logPath, line)
	_, files, _, err := tailer.Poll()
	if err != nil || len(files) != 0 {
		t.Fatalf("EOE 未到不应输出: files=%+v", files)
	}
	time.Sleep(80 * time.Millisecond)
	_, _, _, err = tailer.Poll()
	if err != nil {
		t.Fatal(err)
	}
	if tailer.AssemblyStats().ExpiredPending == 0 {
		t.Fatalf("超 TTL 未收到 EOE 应标记不完整事件并计数: %+v", tailer.AssemblyStats())
	}
	if tailer.PendingCount() != 0 {
		t.Fatalf("超 TTL 事件应移出 pending: %d", tailer.PendingCount())
	}
}

func TestAuditPendingSurvivesRotation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 下无稳定 inode/device 语义，轮转测试在 Linux 上验证")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	tailer := newEOESeededTailer(t, logPath, DefaultAuditAssemblyConfig())
	syscallLine := "type=SYSCALL msg=audit(1700000000.700:500): arch=c000003e syscall=257 success=yes exit=3 a0=0 a1=0 a2=2 a3=0 items=1 ppid=1 pid=998 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"nginx\" exe=\"/usr/sbin/nginx\" key=\"sentinel_file\"\n"
	appendAudit(t, logPath, syscallLine)
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatal(err)
	}
	if tailer.PendingCount() == 0 {
		t.Fatalf("轮转前应保留 pending 事件")
	}
	// 轮转：旧文件尾部补上 PATH + EOE，并创建新的 audit.log。
	appendAudit(t, logPath, "type=PATH msg=audit(1700000000.700:500): item=0 name=\"/etc/shadow\" inode=1 dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL\n")
	appendAudit(t, logPath, "type=EOE msg=audit(1700000000.700:500):\n")
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte("type=EOE msg=audit(1700000000.701:1):\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, files, _, err := tailer.Poll()
	if err != nil || len(files) != 1 || files[0].Path != "/etc/shadow" {
		t.Fatalf("轮转期间 pending 事件应被保留并合并输出: files=%+v err=%v", files, err)
	}
}

func TestAuditEventStartAndEndOffsetsAreAbsolute(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	tailer := newEOESeededTailer(t, logPath, DefaultAuditAssemblyConfig())
	seedSize := int64(len("type=EOE msg=audit(1700000000.000:1):\n"))

	eventLines := func(sec, seq int) (string, int64) {
		sys := fmt.Sprintf("type=SYSCALL msg=audit(1700000000.%03d:%d): arch=c000003e syscall=257 success=yes exit=3 a0=0 a1=0 a2=2 a3=0 items=1 ppid=1 pid=998 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"nginx\" exe=\"/usr/sbin/nginx\" key=\"sentinel_file\"\n", sec, seq)
		path := fmt.Sprintf("type=PATH msg=audit(1700000000.%03d:%d): item=0 name=\"/etc/shadow\" inode=1 dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL\n", sec, seq)
		eoe := fmt.Sprintf("type=EOE msg=audit(1700000000.%03d:%d):\n", sec, seq)
		return sys + path + eoe, int64(len(sys) + len(path) + len(eoe))
	}

	first, firstLen := eventLines(900, 600)
	appendAudit(t, logPath, first)
	_, files, _, err := tailer.Poll()
	if err != nil || len(files) != 1 {
		t.Fatalf("应解析出 1 个文件事件: files=%+v err=%v", files, err)
	}
	offs := tailer.EventOffsets()
	starts := tailer.EventStartOffsets()
	if len(offs) != 1 || len(starts) != 1 {
		t.Fatalf("应记录 1 个事件的起止偏移: offs=%v starts=%v", offs, starts)
	}
	var id string
	for k := range offs {
		id = k
	}
	if starts[id] != seedSize {
		t.Fatalf("事件起始偏移应为绝对偏移 %d: got %d", seedSize, starts[id])
	}
	if offs[id] != seedSize+firstLen {
		t.Fatalf("事件结束偏移应为绝对偏移 %d: got %d", seedSize+firstLen, offs[id])
	}
	if starts[id] >= offs[id] {
		t.Fatalf("起始偏移应小于结束偏移: start=%d end=%d", starts[id], offs[id])
	}
	tailer.Commit()

	// 第二轮追加新事件：偏移必须相对文件开头为绝对值，不能把 baseOffset 重复叠加。
	second, secondLen := eventLines(901, 601)
	appendAudit(t, logPath, second)
	_, files, _, err = tailer.Poll()
	if err != nil || len(files) != 1 {
		t.Fatalf("第二轮应解析出 1 个文件事件: files=%+v err=%v", files, err)
	}
	offs2 := tailer.EventOffsets()
	starts2 := tailer.EventStartOffsets()
	if len(offs2) != 1 || len(starts2) != 1 {
		t.Fatalf("第二轮应只记录本轮事件偏移: offs=%v starts=%v", offs2, starts2)
	}
	var id2 string
	for k := range offs2 {
		id2 = k
	}
	wantStart2 := seedSize + firstLen
	wantEnd2 := wantStart2 + secondLen
	if starts2[id2] != wantStart2 || offs2[id2] != wantEnd2 {
		t.Fatalf("第二轮事件偏移应为绝对偏移 start=%d end=%d: got start=%d end=%d", wantStart2, wantEnd2, starts2[id2], offs2[id2])
	}
}

func TestAuditPendingCacheBounded(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	cfg := DefaultAuditAssemblyConfig()
	cfg.MaxPending = 2
	tailer := newEOESeededTailer(t, logPath, cfg)
	var sb strings.Builder
	for i := 0; i < 6; i++ {
		sb.WriteString("type=SYSCALL msg=audit(1700000000.800:")
		sb.WriteString(string(rune('0' + i)))
		sb.WriteString("): arch=c000003e syscall=257 success=yes exit=3 a0=0 a1=0 a2=2 a3=0 items=1 ppid=1 pid=998 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm=\"nginx\" exe=\"/usr/sbin/nginx\" key=\"sentinel_file\"\n")
	}
	appendAudit(t, logPath, sb.String())
	if _, _, _, err := tailer.Poll(); err != nil {
		t.Fatal(err)
	}
	if tailer.PendingCount() > cfg.MaxPending {
		t.Fatalf("pending 缓存必须受限: %d > %d", tailer.PendingCount(), cfg.MaxPending)
	}
	if tailer.AssemblyStats().EvictedPending == 0 {
		t.Fatalf("淘汰未完成事件必须计数，不得静默丢失: %+v", tailer.AssemblyStats())
	}
}
