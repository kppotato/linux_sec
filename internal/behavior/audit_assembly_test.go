package behavior

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditCrossBatchAssembly(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	statePath := filepath.Join(dir, "cursor.json")
	tailer := NewPersistentAuditTailer(logPath, statePath)
	// 首次安装从空日志建立游标，避免跳过首批事件。
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := tailer.Poll()
	if err != nil {
		t.Fatal(err)
	}
	tailer.Commit()

	// 第一批：SYSCALL + PATH 记录（写 /etc/cron.d/backdoor）。
	first := `type=SYSCALL msg=audit(1700000000.100:42): arch=c000003e syscall=257 success=yes exit=3 a0=0 a1=0 a2=2 a3=0 items=1 ppid=1 pid=999 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="nginx" exe="/usr/sbin/nginx" key="sentinel_file"
type=PATH msg=audit(1700000000.100:42): item=0 name="/etc/cron.d/backdoor" inode=1 dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0
`
	if err := os.WriteFile(logPath, []byte(first), 0o600); err != nil {
		t.Fatal(err)
	}
	execs, files, nets, err := tailer.Poll()
	if err != nil {
		t.Fatal(err)
	}
	tailer.Commit()
	if len(files) != 1 || files[0].Path != "/etc/cron.d/backdoor" {
		t.Fatalf("首批应解析出文件写事件: files=%+v execs=%+v nets=%+v", files, execs, nets)
	}

	// 同一事件跨批次补充 CWD + EOE，不应重复输出同一 FileEvent。
	second := `type=CWD msg=audit(1700000000.100:42): cwd="/"
type=EOE msg=audit(1700000000.100:42):
`
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(second)
	_ = f.Close()
	_, files, _, err = tailer.Poll()
	if err != nil {
		t.Fatal(err)
	}
	tailer.Commit()
	if len(files) != 0 {
		t.Fatalf("后续批次不应重复输出已组装事件: %+v", files)
	}
}

func TestAuditEOEAssemblyAcrossChunks(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	tailer := NewAuditTailer(logPath)
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := tailer.Poll()
	if err != nil {
		t.Fatal(err)
	}
	tailer.Commit()
	// 先用一条空 EOE 告知解析器"该日志启用 EOE"。
	seed := "type=EOE msg=audit(1700000000.000:1):\n"
	if err := os.WriteFile(logPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err = tailer.Poll()
	if err != nil {
		t.Fatal(err)
	}
	tailer.Commit()
	// 日志启用 EOE 时，SYSCALL + PATH 在第一批，EOE 在第二批：应等 EOE 到达才输出完整事件。
	first := `type=SYSCALL msg=audit(1700000000.200:77): arch=c000003e syscall=257 success=yes exit=3 a0=0 a1=0 a2=2 a3=0 items=1 ppid=1 pid=998 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="nginx" exe="/usr/sbin/nginx" key="sentinel_file"
type=PATH msg=audit(1700000000.200:77): item=0 name="/etc/shadow" inode=1 dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL
`
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(first)
	_ = f.Close()
	_, files, _, err := tailer.Poll()
	if err != nil {
		t.Fatal(err)
	}
	tailer.Commit()
	if len(files) != 0 {
		t.Fatalf("启用 EOE 时首批不应提前输出未完整事件: %+v", files)
	}
	eoe := "type=EOE msg=audit(1700000000.200:77):\n"
	f, err = os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(eoe)
	_ = f.Close()
	_, files, _, err = tailer.Poll()
	if err != nil {
		t.Fatal(err)
	}
	tailer.Commit()
	if len(files) != 1 || files[0].Path != "/etc/shadow" {
		t.Fatalf("EOE 到达后应输出完整事件: %+v", files)
	}
	// 有界组装缓存不应无限增长。
	if len(tailer.pending) > auditAssemblyMaxPending || len(tailer.emitted) > auditAssemblyMaxEmitted {
		t.Fatalf("组装缓存超出上限: pending=%d emitted=%d", len(tailer.pending), len(tailer.emitted))
	}
}
