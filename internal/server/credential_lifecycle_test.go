package server

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func newLifecycleStore(t *testing.T, seed []string) (*CredentialStore, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent-credentials.json")
	s, err := NewCredentialStore(path, seed, true)
	if err != nil {
		t.Fatal(err)
	}
	return s, path
}

// P1-1：撤销 Token 重启后不得复活（seed 不能覆盖权威凭据库）。
func TestRevokedTokenDoesNotReviveOnRestart(t *testing.T) {
	const tok = "revoked-agent-token-0123456789"
	seed := []string{"agent-a:" + tok}
	s, path := newLifecycleStore(t, seed)
	if err := s.Revoke("agent-a", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, res := s.Authenticate(tok, "agent-a", time.Now()); res != AuthRevoked {
		t.Fatalf("撤销后应 AuthRevoked，实际 %s", res)
	}
	// 重建 CredentialStore，seed 中仍含旧 Token，但权威凭据库不得被覆盖。
	s2, err := NewCredentialStore(path, seed, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, res := s2.Authenticate(tok, "agent-a", time.Now()); res != AuthRevoked {
		t.Fatalf("重启后已撤销 Token 不得复活，实际 %s", res)
	}
	for _, c := range s2.List() {
		if c.Enabled || c.RevokedAt.IsZero() {
			t.Fatalf("重启后撤销状态被篡改: %+v", c)
		}
	}
}

// P1-1：禁用 Token 重启后不得被 seed 自动启用。
func TestDisabledTokenDoesNotReviveOnRestart(t *testing.T) {
	const tok = "disabled-agent-token-0123456789"
	seed := []string{"agent-a:" + tok}
	s, path := newLifecycleStore(t, seed)
	if err := s.SetEnabled("agent-a", false, time.Now()); err != nil {
		t.Fatal(err)
	}
	s2, err := NewCredentialStore(path, seed, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, res := s2.Authenticate(tok, "agent-a", time.Now()); res != AuthDisabled {
		t.Fatalf("重启后已禁用 Token 不得被 seed 启用，实际 %s", res)
	}
}

// P1-2：事务式持久化在 5 类故障下均不得提交内存或破坏磁盘状态。
func TestTransactionalPersistFailures(t *testing.T) {
	const tok = "tx-agent-token-0123456789"
	newStore := func(t *testing.T) (*CredentialStore, string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "creds.json")
		s, err := NewCredentialStore(path, []string{"agent-a:" + tok}, false)
		if err != nil {
			t.Fatal(err)
		}
		return s, path
	}
	faults := []struct {
		name string
		make func(base persistHooks) persistHooks
	}{
		{"create_temp", func(b persistHooks) persistHooks {
			b.CreateTemp = func(dir, pattern string) (*os.File, error) { return nil, errors.New("inject create temp") }
			return b
		}},
		{"write", func(b persistHooks) persistHooks {
			b.Write = func(f *os.File, data []byte) (int, error) { return 0, errors.New("inject write") }
			return b
		}},
		{"short_write", func(b persistHooks) persistHooks {
			b.Write = func(f *os.File, data []byte) (int, error) { return len(data) - 1, nil }
			return b
		}},
		{"fsync", func(b persistHooks) persistHooks {
			b.Sync = func(f *os.File) error { return errors.New("inject fsync") }
			return b
		}},
		{"rename", func(b persistHooks) persistHooks {
			b.Rename = func(oldpath, newpath string) error { return errors.New("inject rename") }
			return b
		}},
		{"dir_fsync", func(b persistHooks) persistHooks {
			b.DirSync = func(d *os.File) error { return errors.New("inject dir fsync") }
			return b
		}},
	}
	for _, f := range faults {
		t.Run(f.name, func(t *testing.T) {
			s, path := newStore(t)
			s.hooks = f.make(defaultPersistHooks())
			if err := s.Revoke("agent-a", time.Now()); err == nil {
				t.Fatal("撤销持久化失败必须返回明确错误")
			}
			// 内存不得提交撤销状态。
			if _, res := s.Authenticate(tok, "agent-a", time.Now()); res != AuthOK {
				t.Fatalf("撤销失败后内存不得提交，实际 %s", res)
			}
			// 磁盘与内存必须一致：重新加载后仍有效。
			reloaded, err := NewCredentialStore(path, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			if _, res := reloaded.Authenticate(tok, "agent-a", time.Now()); res != AuthOK {
				t.Fatalf("磁盘状态与内存不一致，实际 %s", res)
			}
		})
	}
}

// P1-3：SetEnabled 不得清空 ExpiresAt，过期 Token 不能通过禁用/启用复活。
func TestSetEnabledDoesNotReviveExpiredToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "creds.json")
	now := time.Now()
	expired := now.Add(-time.Minute)
	f := credentialFile{Version: 1, Agents: []AgentCredential{{
		AgentID: "agent-a", TokenHash: hashToken("expired-agent-token-0123456789"),
		Enabled: true, CreatedAt: now.Add(-time.Hour), UpdatedAt: now, ExpiresAt: expired,
	}}}
	data, _ := json.MarshalIndent(f, "", "  ")
	if err := atomicWritePrivate(path, data); err != nil {
		t.Fatal(err)
	}
	s, err := NewCredentialStore(path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, res := s.Authenticate("expired-agent-token-0123456789", "agent-a", now); res != AuthExpired {
		t.Fatalf("过期 Token 应 AuthExpired，实际 %s", res)
	}
	if err := s.SetEnabled("agent-a", false, now); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEnabled("agent-a", true, now); !errors.Is(err, ErrTokenNotRevivable) {
		t.Fatalf("启用已过期 Token 应拒绝，实际 %v", err)
	}
	for _, c := range s.List() {
		if !c.ExpiresAt.Equal(expired) {
			t.Fatalf("ExpiresAt 不得被清空或改写: %+v", c)
		}
	}
	if _, res := s.Authenticate("expired-agent-token-0123456789", "agent-a", now); res == AuthOK {
		t.Fatalf("启用失败后过期 Token 绝不能通过认证，实际 %s", res)
	}
}

// P1-4：Register 不得复活已撤销 Token，重复注册必须返回冲突。
func TestRegisterDoesNotReviveRevokedToken(t *testing.T) {
	const tok = "register-revive-token-0123456789"
	s, _ := newLifecycleStore(t, nil)
	if _, err := s.Register("agent-a", tok, time.Now(), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke("agent-a", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register("agent-a", tok, time.Now(), 5*time.Minute); !errors.Is(err, ErrTokenConflict) {
		t.Fatalf("重复注册已撤销 Token 应返回冲突，实际 %v", err)
	}
	if _, res := s.Authenticate(tok, "agent-a", time.Now()); res != AuthRevoked {
		t.Fatalf("已撤销 Token 必须继续无效，实际 %s", res)
	}
	// 新注册必须生成全新 Token。
	newTok, err := s.Register("agent-a", "", time.Now(), 5*time.Minute)
	if err != nil || newTok == tok || len(newTok) < 16 {
		t.Fatalf("重新注册应生成全新 Token: %q %v", newTok, err)
	}
	if _, res := s.Authenticate(newTok, "agent-a", time.Now()); res != AuthOK {
		t.Fatalf("新 Token 应可用，实际 %s", res)
	}
}

// P1-5：Agent Token 不得与 admin/superadmin Token 冲突，管理员之间也不得重复。
func TestTokenConflictsWithAdmins(t *testing.T) {
	const adminTok = "admin-conflict-token-0123456789"
	const superTok = "super-conflict-token-0123456789"
	if _, err := NewAuthManager(nil, []string{
		"viewer:admin:" + adminTok,
		"root:superadmin:" + adminTok,
	}); err == nil {
		t.Fatal("admin 与 superadmin 使用相同 Token 必须拒绝启动")
	}
	creds, err := NewCredentialStore("", []string{"pending:" + adminTok}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAuthManager(creds, []string{
		"viewer:admin:" + adminTok,
		"root:superadmin:" + superTok,
	}); err == nil {
		t.Fatal("Agent Token 与 admin Token 重复必须拒绝启动")
	}
	// 正常不同 Token 可启动。
	creds2, err := NewCredentialStore("", []string{"agent-a:agent-conflict-token-0123456789"}, false)
	if err != nil {
		t.Fatal(err)
	}
	am2, err := NewAuthManager(creds2, []string{
		"viewer:admin:" + adminTok,
		"root:superadmin:" + superTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	// 动态注册 admin Token 必须失败。
	if _, err := creds2.Register("agent-b", adminTok, time.Now(), 5*time.Minute); !errors.Is(err, ErrTokenConflict) {
		t.Fatalf("动态注册 admin Token 应冲突，实际 %v", err)
	}
	if _, err := creds2.Register("agent-b", superTok, time.Now(), 5*time.Minute); !errors.Is(err, ErrTokenConflict) {
		t.Fatalf("动态注册 superadmin Token 应冲突，实际 %v", err)
	}
	// 自动绑定 pending admin Token 也必须失败。
	r, _ := http.NewRequest("POST", "http://x/api/v1/agent/heartbeat", nil)
	r.Header.Set("Authorization", "Bearer "+adminTok)
	if _, res := am2.AuthenticateAgent(r, "agent-b"); res != AuthInvalidToken {
		t.Fatalf("pending admin Token 不得绑定为 Agent，实际 %s", res)
	}
	if _, err := creds2.Register("agent-b", "", time.Now(), 5*time.Minute); err != nil {
		t.Fatalf("正常不同 Token 注册应成功: %v", err)
	}
}

// P2-9：凭据文件安全检查（0600 正常，0644/0666/符号链接/非普通文件/不可信父目录拒绝）。
func TestPrivateFileSecurityChecks(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.txt")
	if err := os.WriteFile(good, []byte("agent-a:agent-secret-token-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateFile(good); err != nil {
		t.Fatalf("0600 普通文件应允许: %v", err)
	}
	for _, mode := range []os.FileMode{0o644, 0o666} {
		p := filepath.Join(dir, "mode.txt")
		_ = os.WriteFile(p, []byte("x"), mode)
		_ = os.Chmod(p, mode)
		if runtime.GOOS != "windows" {
			if _, err := readPrivateFile(p); err == nil {
				t.Fatalf("权限 %04o 应拒绝", mode)
			}
		}
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(good, link); err == nil {
		if _, err := readPrivateFile(link); err == nil {
			t.Fatal("符号链接必须拒绝")
		}
	}
	if _, err := readPrivateFile(dir); err == nil {
		t.Fatal("目录等非普通文件必须拒绝")
	}
	if runtime.GOOS != "windows" {
		badDir := filepath.Join(dir, "worldwritable")
		if err := os.Mkdir(badDir, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(badDir, 0o777)
		p := filepath.Join(badDir, "creds.txt")
		_ = os.WriteFile(p, []byte("agent-a:agent-secret-token-0123456789"), 0o600)
		_ = os.Chmod(p, 0o600)
		if _, err := readPrivateFile(p); err == nil || !strings.Contains(err.Error(), "目录") {
			t.Fatalf("不可信父目录应拒绝，实际 %v", err)
		}

		ancestor := filepath.Join(dir, "safe-ancestor")
		if err := os.Mkdir(ancestor, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(ancestor, 0o700)
		unsafeAncestor := filepath.Join(ancestor, "writable-parent")
		if err := os.Mkdir(unsafeAncestor, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(unsafeAncestor, 0o777)
		child := filepath.Join(unsafeAncestor, "private-child")
		if err := os.Mkdir(child, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(child, 0o700)
		ancestorFile := filepath.Join(child, "creds.txt")
		if err := os.WriteFile(ancestorFile, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readPrivateFile(ancestorFile); err == nil {
			t.Fatal("中间路径组件可被组/其他用户写时必须拒绝")
		}

		linkRoot := filepath.Join(dir, "ancestor-link")
		if err := os.Symlink(ancestor, linkRoot); err == nil {
			linkedFile := filepath.Join(linkRoot, "writable-parent", "private-child", "creds.txt")
			if _, err := readPrivateFile(linkedFile); err == nil {
				t.Fatal("中间路径组件是符号链接时必须拒绝")
			}
			if err := atomicWritePrivate(filepath.Join(linkRoot, "new.json"), []byte("{}")); err == nil {
				t.Fatal("原子写入不得通过中间符号链接目录")
			}
		}
	}
}

func TestEnsurePrivateDataDirectoryRejectsUnsafeComponents(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX owner/write permission checks apply to Linux production")
	}
	base := t.TempDir()
	unsafe := filepath.Join(base, "writable-data")
	if err := os.Mkdir(unsafe, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(unsafe, 0o777)
	if err := ensurePrivateDirectory(unsafe, 0o700); err == nil {
		t.Fatal("组/其他用户可写的数据目录必须拒绝")
	}
	link := filepath.Join(base, "data-link")
	if err := os.Symlink(base, link); err == nil {
		if err := ensurePrivateDirectory(filepath.Join(link, "nested"), 0o700); err == nil {
			t.Fatal("通过中间符号链接创建数据目录必须拒绝")
		}
	}
}

func TestCredentialLockRejectsUnsafeLockFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("生产环境使用 Unix flock；Windows 仅用于开发机兼容")
	}
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "agent-credentials.json")
	target := filepath.Join(dir, "attacker-controlled")
	if err := os.WriteFile(target, []byte("lock target"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := dbPath + ".lock"
	if err := os.Symlink(target, lockPath); err == nil {
		if _, err := lockCredentialDB(dbPath); err == nil {
			t.Fatal("凭据锁不得跟随符号链接")
		}
		if err := os.Remove(lockPath); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(target, lockPath); err == nil {
		if _, err := lockCredentialDB(dbPath); err == nil {
			t.Fatal("凭据锁不得接受硬链接")
		}
		if err := os.Remove(lockPath); err != nil {
			t.Fatal(err)
		}
	}
}

// Helper subprocess used by TestCredentialDBLockSerializesProcesses.
func TestCredentialDBLockHelperProcess(t *testing.T) {
	if os.Getenv("SENTINEL_CREDENTIAL_LOCK_HELPER") != "1" {
		return
	}
	fmt.Fprintln(os.Stdout, "ready")
	unlock, err := lockCredentialDB(os.Getenv("SENTINEL_CREDENTIAL_DB_PATH"))
	if err != nil {
		fmt.Fprintln(os.Stdout, "error:", err)
		t.FailNow()
	}
	defer unlock()
	fmt.Fprintln(os.Stdout, "acquired")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestCredentialDBLockSerializesProcesses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("生产环境使用 Unix flock；Windows 仅验证开发机兼容")
	}
	dbPath := filepath.Join(t.TempDir(), "agent-credentials.json")
	unlock, err := lockCredentialDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	parentLocked := true
	defer func() {
		if parentLocked {
			unlock()
		}
	}()

	cmd := exec.Command(os.Args[0], "-test.run=^TestCredentialDBLockHelperProcess$")
	cmd.Env = append(os.Environ(), "SENTINEL_CREDENTIAL_LOCK_HELPER=1", "SENTINEL_CREDENTIAL_DB_PATH="+dbPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	childDone := false
	defer func() {
		if childDone {
			return
		}
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	reader := bufio.NewReader(stdout)
	ready, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(ready) != "ready" {
		t.Fatalf("子进程未进入凭据锁测试: line=%q err=%v", ready, err)
	}
	acquiredCh := make(chan string, 1)
	go func() {
		line, _ := reader.ReadString('\n')
		acquiredCh <- strings.TrimSpace(line)
	}()
	select {
	case got := <-acquiredCh:
		if strings.HasPrefix(got, "error:") {
			t.Fatalf("子进程锁失败: %s", got)
		}
		if got == "acquired" {
			t.Fatal("第二个进程必须等待第一个进程释放凭据锁")
		}
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	parentLocked = false
	select {
	case got := <-acquiredCh:
		if got != "acquired" {
			t.Fatalf("释放后子进程应取得锁，实际 %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("父进程释放锁后子进程仍未取得锁")
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("凭据锁辅助子进程退出失败: %v", err)
	}
	childDone = true
}

func TestCredentialReconcileChecksOperationMarkerAndStableFingerprint(t *testing.T) {
	_, path := newLifecycleStore(t, []string{"agent-a:existing-agent-token-0123456789"})
	reloaded, err := NewCredentialStore(path, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	intent := AuditEvent{
		OpID: "credential-operation-test", Action: "credential.rotate", Target: "agent-a", Before: reloaded.Fingerprint("agent-a"),
	}
	fingerprint := reloaded.Fingerprint("agent-a")
	if _, res := reloaded.Authenticate("existing-agent-token-0123456789", "agent-a", time.Now().Add(2*time.Minute)); res != AuthOK {
		t.Fatalf("LastSeen 更新前认证应成功: %s", res)
	}
	if reloaded.Fingerprint("agent-a") != fingerprint {
		t.Fatal("LastSeen 统计变化不得污染凭据恢复指纹")
	}
	if _, status := reconcileCredentialState(reloaded, intent); status != "not_applied" {
		t.Fatalf("Before 指纹未变可证明 rotate 尚未执行，实际 %s", status)
	}
	if _, err := reloaded.RegisterWithOperationID("agent-a", "new-agent-token-0123456789", time.Now(), 5*time.Minute, intent.OpID); err != nil {
		t.Fatal(err)
	}
	reloadedAfter, err := NewCredentialStore(path, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if after, status := reconcileCredentialState(reloadedAfter, intent); status != "consistent" || after != "credential_active" {
		t.Fatalf("同一事务持久化的 operation ID 应证明 rotate 已提交: after=%s status=%s", after, status)
	}
}

func TestConcurrentRegisterSameTokenOnlyOneSucceeds(t *testing.T) {
	const workers = 32
	const token = "concurrent-agent-token-0123456789"
	s, _ := newLifecycleStore(t, nil)
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Register("agent-race", token, time.Now(), 5*time.Minute)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	succeeded := 0
	for err := range errs {
		if err == nil {
			succeeded++
		} else if !errors.Is(err, ErrTokenConflict) {
			t.Fatalf("并发重复注册应仅返回冲突，实际 %v", err)
		}
	}
	if succeeded != 1 || len(s.List()) != 1 {
		t.Fatalf("同一 Token 并发注册必须 exactly-once: successes=%d credentials=%d", succeeded, len(s.List()))
	}
	if _, res := s.Authenticate(token, "agent-race", time.Now()); res != AuthOK {
		t.Fatalf("唯一成功注册的 Token 应可认证: %s", res)
	}
}

func TestConcurrentCredentialInitializationDoesNotOverwriteSeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-credentials.json")
	seeds := [][]string{
		{"agent-a:seed-agent-a-token-0123456789"},
		{"agent-b:seed-agent-b-token-0123456789"},
	}
	const workers = 12
	results := make(chan *CredentialStore, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(seed []string) {
			defer wg.Done()
			s, err := NewCredentialStore(path, seed, false)
			if err != nil {
				errs <- err
				return
			}
			results <- s
		}(seeds[i%len(seeds)])
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatalf("并发初始化失败: %v", err)
	}
	var winner string
	for s := range results {
		list := s.List()
		if len(list) != 1 {
			t.Fatalf("每个初始化实例都应读取同一个完整库，凭据数=%d", len(list))
		}
		if winner == "" {
			winner = list[0].AgentID
		} else if list[0].AgentID != winner {
			t.Fatalf("并发 seed 导致实例读到不同状态: winner=%s got=%s", winner, list[0].AgentID)
		}
	}
	final, err := NewCredentialStore(path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !final.LoadedFromDisk() || len(final.List()) != 1 || final.List()[0].AgentID != winner {
		t.Fatalf("并发初始化不得覆盖或混合权威数据: loaded=%v agents=%+v", final.LoadedFromDisk(), final.List())
	}
}

func TestCredentialLockRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 开发机重解析点行为单独由 CreateFile 实现覆盖")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "agent-credentials.json")
	target := filepath.Join(dir, "other.lock")
	if err := os.WriteFile(target, []byte("not a lock"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+".lock"); err != nil {
		t.Skipf("当前环境不支持符号链接: %v", err)
	}
	if _, err := NewCredentialStore(path, []string{"agent-a:agent-safe-token-0123456789"}, false); err == nil {
		t.Fatal("凭据锁符号链接必须拒绝")
	}
}
