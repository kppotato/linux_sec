package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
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
	}
}

func TestCredentialReconcileChecksIntentSnapshot(t *testing.T) {
	s, _ := newLifecycleStore(t, []string{"agent-a:existing-agent-token-0123456789"})
	intent := AuditEvent{
		Action: "credential.rotate", Target: "agent-a", Before: s.Fingerprint("agent-a"),
	}
	if _, status := reconcileCredentialState(s, intent); status != "mismatch" {
		t.Fatalf("未执行 rotate 时，旧 active 凭据不能冒充操作已完成: %s", status)
	}
	if _, err := s.Register("agent-a", "new-agent-token-0123456789", time.Now(), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if after, status := reconcileCredentialState(s, intent); status != "consistent" || after != "credential_active" {
		t.Fatalf("提交 rotate 后应可恢复识别: after=%s status=%s", after, status)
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
