package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// AgentCredential 单台 Agent 的独立身份凭据。
// 服务端只保存 Token 的 SHA-256 哈希，绝不保存明文 Token。
type AgentCredential struct {
	AgentID   string    `json:"agent_id"`
	TokenHash string    `json:"token_hash"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	LastSeen  time.Time `json:"last_seen,omitempty"`
	RevokedAt time.Time `json:"revoked_at,omitempty"`
	// ExpiresAt 仅用于凭据轮换宽限期：旧 Token 在宽限期内仍可完成在途 WAL 重试，避免丢事件。
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

type credentialFile struct {
	Version int               `json:"version"`
	Agents  []AgentCredential `json:"agents"`
}

// CredentialStore 管理 Agent 独立凭据：支持注册、禁用、启用、撤销、轮换、AgentID 绑定。
// 兼容模式（AutoBind=true）下，首次出现的 Token 会与请求体 AgentID 自动绑定，
// 此后同一 Token 不得再伪装为其他 AgentID，防止攻击者伪造其他主机事件。
type CredentialStore struct {
	mu            sync.RWMutex
	path          string
	byHash        map[string]*AgentCredential
	byAgent       map[string][]*AgentCredential
	pendingHashes map[string]bool // --token 兼容模式：首次上报时绑定对应 AgentID
	autoBind      bool
}

// NewCredentialStore 加载凭据库；seedLines 每行格式 "agentID:token"（# 开头为注释）。
// "pending:token" 表示该 Token 尚未绑定 AgentID，首次上报时自动绑定（仅兼容模式）。
// 若 path 不存在，创建 0700 目录与 0600 文件；凭据文件权限异常时拒绝加载。
func NewCredentialStore(path string, seedLines []string, autoBind bool) (*CredentialStore, error) {
	s := &CredentialStore{
		path:          path,
		byHash:        map[string]*AgentCredential{},
		byAgent:       map[string][]*AgentCredential{},
		pendingHashes: map[string]bool{},
		autoBind:      autoBind,
	}
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("创建凭据目录失败: %w", err)
		}
		if info, err := os.Lstat(path); err == nil {
			if err := verifyPrivatePerm(path, info); err != nil {
				return nil, err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("读取凭据文件失败: %w", err)
			}
			var f credentialFile
			if err := json.Unmarshal(data, &f); err != nil {
				return nil, fmt.Errorf("解析凭据文件失败: %w", err)
			}
			for i := range f.Agents {
				c := f.Agents[i]
				if c.AgentID == "" || c.TokenHash == "" {
					continue
				}
				s.putLocked(c)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("检查凭据文件失败: %w", err)
		}
	}
	for _, line := range seedLines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		agentID, tok, ok := strings.Cut(line, ":")
		agentID, tok = strings.TrimSpace(agentID), strings.TrimSpace(tok)
		if !ok || agentID == "" || tok == "" {
			return nil, fmt.Errorf("Agent 凭据格式错误（应为 agentID:token）")
		}
		if agentID == "pending" {
			if autoBind {
				s.pendingHashes[hashToken(tok)] = true
			}
			continue
		}
		now := time.Now()
		c := AgentCredential{
			AgentID:   agentID,
			TokenHash: hashToken(tok),
			Enabled:   true,
			CreatedAt: now,
			UpdatedAt: now,
		}
		// 已存在则仅恢复启用状态，保留 LastSeen。
		if old, ok := s.byHash[c.TokenHash]; ok && old.AgentID == agentID {
			c = *old
			c.Enabled = true
			c.RevokedAt = time.Time{}
			c.UpdatedAt = now
		}
		s.putLocked(c)
	}
	if len(seedLines) > 0 || len(s.byHash) > 0 {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *CredentialStore) putLocked(c AgentCredential) {
	if old, ok := s.byHash[c.TokenHash]; ok {
		s.removeFromAgentLocked(*old)
	}
	s.byHash[c.TokenHash] = &c
	s.byAgent[c.AgentID] = append(s.byAgent[c.AgentID], &c)
}

func (s *CredentialStore) removeFromAgentLocked(c AgentCredential) {
	list := s.byAgent[c.AgentID]
	out := list[:0]
	for _, x := range list {
		if x.TokenHash != c.TokenHash {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		delete(s.byAgent, c.AgentID)
	} else {
		s.byAgent[c.AgentID] = out
	}
}

// saveLocked 原子写入凭据文件（0600 + 目录 fsync），确保崩溃后凭据不丢失或损坏。
func (s *CredentialStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	f := credentialFile{Version: 1, Agents: make([]AgentCredential, 0, len(s.byHash))}
	for _, c := range s.byHash {
		f.Agents = append(f.Agents, *c)
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return atomicWritePrivate(s.path, data)
}

// verifyPrivatePerm 校验敏感文件的 POSIX 权限（Linux 生产强制 0600；Windows 开发机无 POSIX 权限位语义）。
func verifyPrivatePerm(path string, info os.FileInfo) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if info.Mode()&0o077 != 0 {
		return fmt.Errorf("敏感文件 %s 权限过宽（需 0600，当前 %04o）", path, info.Mode().Perm())
	}
	return nil
}

// atomicWritePrivate 以 0600 原子写敏感文件，并同步目录，避免掉电丢失。
func atomicWritePrivate(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".sentinel-private-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// AuthResult 凭据校验结果（用于审计与错误分类，绝不回显 Token）。
type AuthResult string

const (
	AuthOK            AuthResult = "ok"
	AuthInvalidToken  AuthResult = "invalid_token"
	AuthDisabled      AuthResult = "disabled"
	AuthRevoked       AuthResult = "revoked"
	AuthExpired       AuthResult = "expired"
	AuthMissingAgent  AuthResult = "missing_agent_id"
	AuthAgentMismatch AuthResult = "agent_mismatch"
)

// Authenticate 校验 Token 与请求体 AgentID 的绑定关系，成功后更新 LastSeen。
func (s *CredentialStore) Authenticate(token, agentID string, now time.Time) (Principal, AuthResult) {
	if s == nil || token == "" {
		return Principal{}, AuthInvalidToken
	}
	if agentID == "" {
		return Principal{}, AuthMissingAgent
	}
	h := hashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.byHash[h]
	if !ok {
		if !s.autoBind || !s.pendingHashes[h] {
			return Principal{}, AuthInvalidToken
		}
		delete(s.pendingHashes, h)
		// 兼容模式：首次使用该 Token 时绑定到请求体 AgentID；后续不再允许改绑。
		c = &AgentCredential{
			AgentID:   agentID,
			TokenHash: h,
			Enabled:   true,
			CreatedAt: now,
			UpdatedAt: now,
			LastSeen:  now,
		}
		s.putLocked(*c)
		if err := s.saveLocked(); err != nil {
			return Principal{}, AuthInvalidToken
		}
		return Principal{Subject: agentID, Role: RoleAgent, AgentID: agentID, TokenHash: h}, AuthOK
	}
	if !c.RevokedAt.IsZero() {
		return Principal{}, AuthRevoked
	}
	if !c.Enabled {
		return Principal{}, AuthDisabled
	}
	if !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt) {
		return Principal{}, AuthExpired
	}
	if c.AgentID != agentID {
		return Principal{}, AuthAgentMismatch
	}
	if now.Sub(c.LastSeen) >= time.Minute {
		c.LastSeen = now
		_ = s.saveLocked()
	}
	return Principal{Subject: c.AgentID, Role: RoleAgent, AgentID: c.AgentID, TokenHash: h}, AuthOK
}

// Register 注册或轮换单台 Agent 凭据，返回明文 Token（仅在创建时返回一次）。
// 现有凭据进入 5 分钟宽限期，避免轮询重试中的 WAL 事件因轮换丢失。
func (s *CredentialStore) Register(agentID, token string, now time.Time, grace time.Duration) (string, error) {
	if agentID == "" {
		return "", errors.New("缺少 agent_id")
	}
	if token == "" {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", fmt.Errorf("生成 Agent Token 失败: %w", err)
		}
		token = hex.EncodeToString(b[:])
	}
	if len(token) < 16 {
		return "", errors.New("Agent Token 长度至少 16 字节")
	}
	h := hashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, old := range s.byAgent[agentID] {
		if old.TokenHash == h {
			old.Enabled = true
			old.RevokedAt = time.Time{}
			old.ExpiresAt = time.Time{}
			old.UpdatedAt = now
			_ = s.saveLocked()
			return token, nil
		}
	}
	for _, old := range s.byAgent[agentID] {
		if old.RevokedAt.IsZero() && old.ExpiresAt.IsZero() {
			old.ExpiresAt = now.Add(grace)
			old.UpdatedAt = now
		}
	}
	c := AgentCredential{
		AgentID:   agentID,
		TokenHash: h,
		Enabled:   true,
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.putLocked(c)
	if err := s.saveLocked(); err != nil {
		return "", err
	}
	return token, nil
}

// SetEnabled 禁用或启用单台 Agent，禁用立即生效。
func (s *CredentialStore) SetEnabled(agentID string, enabled bool, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.byAgent[agentID]
	if len(list) == 0 {
		return fmt.Errorf("Agent %s 不存在", agentID)
	}
	for _, c := range list {
		if enabled {
			if !c.RevokedAt.IsZero() {
				continue // 已撤销的凭据不能通过启用恢复，必须重新注册
			}
			c.Enabled = true
			c.ExpiresAt = time.Time{}
		} else {
			c.Enabled = false
		}
		c.UpdatedAt = now
	}
	return s.saveLocked()
}

// Revoke 撤销单台 Agent 的全部凭据，立即拒绝后续请求。
func (s *CredentialStore) Revoke(agentID string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.byAgent[agentID]
	if len(list) == 0 {
		return fmt.Errorf("Agent %s 不存在", agentID)
	}
	for _, c := range list {
		c.Enabled = false
		c.RevokedAt = now
		c.UpdatedAt = now
	}
	return s.saveLocked()
}

// List 返回凭据列表（只含 TokenHash，不含明文）。
func (s *CredentialStore) List() []AgentCredential {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AgentCredential, 0, len(s.byHash))
	for _, c := range s.byHash {
		out = append(out, *c)
	}
	return out
}

// Count 返回当前凭据数量。
func (s *CredentialStore) Count() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byHash) + len(s.pendingHashes)
}

// Hashes 返回全部已登记 Token 哈希（含待绑定），用于校验管理端凭据不与 Agent 凭据复用。
func (s *CredentialStore) Hashes() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.byHash)+len(s.pendingHashes))
	for h := range s.byHash {
		out = append(out, h)
	}
	for h := range s.pendingHashes {
		out = append(out, h)
	}
	return out
}
