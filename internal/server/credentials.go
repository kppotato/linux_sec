package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	// ErrTokenConflict 表示新注册 Token 与已有凭据或管理员凭据冲突，禁止覆盖或复活。
	ErrTokenConflict = errors.New("Token 冲突：已存在或与管理员凭据重复，禁止注册或复活")
	// ErrTokenNotRevivable 表示已撤销/已过期的 Token 不能通过启用恢复。
	ErrTokenNotRevivable = errors.New("Token 已撤销或已过期，禁止重新启用")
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
	// 一旦过期，永远不允许通过 Enable 或 Register 清空并复活。
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	// LastOperationID 与凭据状态在同一原子快照落盘，用于将审计 intent 与已提交事务精确关联。
	LastOperationID string `json:"last_operation_id,omitempty"`
}

type credentialFile struct {
	Version int               `json:"version"`
	Agents  []AgentCredential `json:"agents"`
}

// CredentialStore 管理 Agent 独立凭据：支持注册、禁用、启用、撤销、轮换、AgentID 绑定。
// 所有状态变更采用事务式持久化：先写副本到临时文件并 fsync/rename/目录 fsync，
// 全部成功后才提交内存；任何失败都不提交内存状态，且撤销失败必须返回明确错误。
type CredentialStore struct {
	mu             sync.RWMutex
	path           string
	byHash         map[string]*AgentCredential
	byAgent        map[string][]*AgentCredential
	pendingHashes  map[string]bool // --token 兼容模式：首次上报时绑定对应 AgentID
	autoBind       bool
	loadedFromDisk bool // 本次启动是否加载了既有权威凭据库；缺失后由 seed 重建不能用于恢复证明
	tokenGuard     func(hash string) error
	hooks          persistHooks
}

// NewCredentialStore 加载凭据库；seedLines 仅在凭据库首次初始化时生效。
// 已存在的凭据数据库是唯一权威数据源，seed 绝不能覆盖撤销/禁用/过期状态。
// 初始化过程持有进程内锁与文件独占锁，防止并发启动重复初始化或状态覆盖。
func NewCredentialStore(path string, seedLines []string, autoBind bool) (*CredentialStore, error) {
	s := &CredentialStore{
		path:          path,
		byHash:        map[string]*AgentCredential{},
		byAgent:       map[string][]*AgentCredential{},
		pendingHashes: map[string]bool{},
		autoBind:      autoBind,
		hooks:         defaultPersistHooks(),
	}
	if path != "" {
		if err := ensurePrivateDirectory(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("创建或校验凭据目录失败: %w", err)
		}
		unlock, err := lockCredentialDB(path)
		if err != nil {
			return nil, err
		}
		defer unlock()
		if _, err := os.Lstat(path); err == nil {
			data, err := readPrivateFile(path)
			if err != nil {
				return nil, err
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
			s.loadedFromDisk = true
			// 关键：已有凭据库为权威数据源，完全忽略 seed，禁止复活撤销/禁用 Token。
			return s, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("检查凭据文件失败: %w", err)
		}
	}

	// 首次初始化：仅在没有权威凭据库时应用 seed。
	if err := s.applySeed(seedLines); err != nil {
		return nil, err
	}
	if len(seedLines) > 0 || len(s.byHash) > 0 {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *CredentialStore) applySeed(seedLines []string) error {
	for _, line := range seedLines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		agentID, tok, ok := strings.Cut(line, ":")
		agentID, tok = strings.TrimSpace(agentID), strings.TrimSpace(tok)
		if !ok || agentID == "" || tok == "" {
			return fmt.Errorf("Agent 凭据格式错误（应为 agentID:token）")
		}
		if agentID == "pending" {
			if s.autoBind {
				s.pendingHashes[hashToken(tok)] = true
			}
			continue
		}
		h := hashToken(tok)
		if s.tokenGuard != nil {
			if err := s.tokenGuard(h); err != nil {
				return err
			}
		}
		if _, exists := s.byHash[h]; exists {
			return fmt.Errorf("初始凭据存在重复 Token（Agent %s）", agentID)
		}
		now := time.Now()
		s.putLocked(AgentCredential{
			AgentID:   agentID,
			TokenHash: h,
			Enabled:   true,
			CreatedAt: now,
			UpdatedAt: now,
		})
	}
	return nil
}

// SetTokenGuard 注入管理员 Token 冲突检查（由 NewAuthManager 调用）。
func (s *CredentialStore) SetTokenGuard(fn func(hash string) error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.tokenGuard = fn
	s.mu.Unlock()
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

func (s *CredentialStore) snapshotLocked() credentialFile {
	f := credentialFile{Version: 1, Agents: make([]AgentCredential, 0, len(s.byHash))}
	for _, c := range s.byHash {
		f.Agents = append(f.Agents, *c)
	}
	return f
}

func (s *CredentialStore) applySnapshotLocked(f credentialFile) {
	s.byHash = map[string]*AgentCredential{}
	s.byAgent = map[string][]*AgentCredential{}
	for i := range f.Agents {
		s.putLocked(f.Agents[i])
	}
}

func marshalCredentialFile(f credentialFile) ([]byte, error) {
	return json.MarshalIndent(f, "", "  ")
}

// saveLocked 直接持久化当前内存快照（仅用于首次初始化与 LastSeen 更新）。
func (s *CredentialStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	return atomicWritePrivateWithHooks(s.path, mustMarshal(s.snapshotLocked()), s.hooks)
}

func mustMarshal(f credentialFile) []byte {
	data, err := marshalCredentialFile(f)
	if err != nil {
		warnSecurity("序列化凭据快照失败: %v", err)
		return nil
	}
	return data
}

// mutateLocked 事务式更新凭据：在副本上修改 → 原子落盘 → 成功后提交内存。
// 任一步失败都不提交内存状态；父目录 fsync 失败时尽力回滚磁盘旧快照并输出安全告警。
func (s *CredentialStore) mutateLocked(desc string, fn func(*credentialFile) error) error {
	old := s.snapshotLocked()
	oldBytes, err := marshalCredentialFile(old)
	if err != nil {
		return err
	}
	cp := credentialFile{Version: 1, Agents: append([]AgentCredential(nil), old.Agents...)}
	if err := fn(&cp); err != nil {
		return err
	}
	if s.path == "" {
		s.applySnapshotLocked(cp)
		return nil
	}
	data, err := marshalCredentialFile(cp)
	if err != nil {
		return err
	}
	if err := atomicWritePrivateWithHooks(s.path, data, s.hooks); err != nil {
		warnSecurity("凭据持久化失败(%s)，内存状态未提交: %v", desc, err)
		if errors.Is(err, errDirSync) {
			// rename 已生效但目录 fsync 失败：用默认无故障钩子尽力原子恢复旧快照，
			// 保证磁盘与内存一致；回滚仍失败时输出严重告警要求人工核对。
			if rbErr := atomicWritePrivateWithHooks(s.path, oldBytes, defaultPersistHooks()); rbErr != nil {
				warnSecurity("严重告警: 凭据磁盘回滚失败(%s)，请人工核对状态: %v", desc, rbErr)
			}
		}
		return err
	}
	s.applySnapshotLocked(cp)
	return nil
}

func (s *CredentialStore) checkTokenGuardLocked(h string) error {
	if s.tokenGuard != nil {
		return s.tokenGuard(h)
	}
	return nil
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
	AuthTokenConflict AuthResult = "token_conflict"
	AuthCertMismatch  AuthResult = "certificate_identity_mismatch"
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
		if err := s.checkTokenGuardLocked(h); err != nil {
			return Principal{}, AuthTokenConflict
		}
		nc := AgentCredential{
			AgentID:   agentID,
			TokenHash: h,
			Enabled:   true,
			CreatedAt: now,
			UpdatedAt: now,
			LastSeen:  now,
		}
		if err := s.mutateLocked("首次绑定 AgentID", func(f *credentialFile) error {
			for _, x := range f.Agents {
				if x.TokenHash == h {
					return ErrTokenConflict
				}
			}
			f.Agents = append(f.Agents, nc)
			return nil
		}); err != nil {
			warnSecurity("首次绑定 AgentID 失败: %v", err)
			return Principal{}, AuthInvalidToken
		}
		delete(s.pendingHashes, h)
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
		// LastSeen 为统计信息：持久化失败时仅告警并保持内存与磁盘一致，不错误提交内存。
		if err := s.mutateLocked("更新 LastSeen", func(f *credentialFile) error {
			for i := range f.Agents {
				if f.Agents[i].TokenHash == h {
					f.Agents[i].LastSeen = now
				}
			}
			return nil
		}); err != nil {
			warnSecurity("更新 LastSeen 失败: %v", err)
		}
	}
	return Principal{Subject: c.AgentID, Role: RoleAgent, AgentID: c.AgentID, TokenHash: h}, AuthOK
}

// Register 注册或轮换单台 Agent 凭据，返回明文 Token（仅在创建时返回一次）。
// 已存在的 Token（无论启用/禁用/撤销/过期）一律拒绝，绝不复活；
// 现有有效凭据进入 grace 宽限期，避免轮询重试中的 WAL 事件因轮换丢失。
func (s *CredentialStore) Register(agentID, token string, now time.Time, grace time.Duration) (string, error) {
	return s.RegisterWithOperationID(agentID, token, now, grace, "")
}

// RegisterWithOperationID 将审计操作 ID 与凭据变更在同一持久化事务中提交。
func (s *CredentialStore) RegisterWithOperationID(agentID, token string, now time.Time, grace time.Duration, operationID string) (string, error) {
	if agentID == "" {
		return "", errors.New("缺少 agent_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if token != "" {
		if len(token) < 16 {
			return "", errors.New("Agent Token 长度至少 16 字节")
		}
	} else {
		var b [32]byte
		for i := 0; i < 8; i++ {
			if _, err := rand.Read(b[:]); err != nil {
				return "", fmt.Errorf("生成 Agent Token 失败（随机数不可用，禁止弱回退）: %w", err)
			}
			tok := hex.EncodeToString(b[:])
			hash := hashToken(tok)
			if _, exists := s.byHash[hash]; !exists && s.checkTokenGuardLocked(hash) == nil {
				token = tok
				break
			}
		}
		if token == "" {
			return "", ErrTokenConflict
		}
	}
	h := hashToken(token)
	if _, exists := s.byHash[h]; exists {
		return "", fmt.Errorf("%w: Agent %s", ErrTokenConflict, agentID)
	}
	if err := s.checkTokenGuardLocked(h); err != nil {
		return "", fmt.Errorf("%w: %v", ErrTokenConflict, err)
	}
	c := AgentCredential{
		AgentID:         agentID,
		TokenHash:       h,
		Enabled:         true,
		CreatedAt:       now,
		UpdatedAt:       now,
		LastOperationID: operationID,
	}
	if err := s.mutateLocked("注册/轮换 Agent 凭据", func(f *credentialFile) error {
		for _, x := range f.Agents {
			if x.TokenHash == h {
				return fmt.Errorf("%w: Agent %s", ErrTokenConflict, agentID)
			}
			if x.AgentID == agentID && x.RevokedAt.IsZero() && x.ExpiresAt.IsZero() {
				x.ExpiresAt = now.Add(grace)
				x.UpdatedAt = now
				x.LastOperationID = operationID
			}
		}
		f.Agents = append(f.Agents, c)
		return nil
	}); err != nil {
		return "", err
	}
	return token, nil
}

// SetEnabled 禁用或启用单台 Agent。启用不清空 ExpiresAt，已过期或已撤销凭据一律拒绝复活。
func (s *CredentialStore) SetEnabled(agentID string, enabled bool, now time.Time) error {
	return s.SetEnabledWithOperationID(agentID, enabled, now, "")
}

// SetEnabledWithOperationID 将审计操作 ID 与启用状态在同一持久化事务中提交。
func (s *CredentialStore) SetEnabledWithOperationID(agentID string, enabled bool, now time.Time, operationID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.byAgent[agentID]) == 0 {
		return fmt.Errorf("Agent %s 不存在", agentID)
	}
	return s.mutateLocked("启用/禁用 Agent", func(f *credentialFile) error {
		found := false
		for i := range f.Agents {
			if f.Agents[i].AgentID != agentID {
				continue
			}
			found = true
			c := &f.Agents[i]
			if enabled {
				if !c.RevokedAt.IsZero() || (!c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt)) {
					return fmt.Errorf("%w: Agent %s", ErrTokenNotRevivable, agentID)
				}
				c.Enabled = true
				// 绝不清空 ExpiresAt：保留历史轮换过期时间，防止过期 Token 复活。
			} else {
				c.Enabled = false
			}
			c.UpdatedAt = now
			if operationID != "" {
				c.LastOperationID = operationID
			}
		}
		if !found {
			return fmt.Errorf("Agent %s 不存在", agentID)
		}
		return nil
	})
}

// Revoke 撤销单台 Agent 的全部凭据，立即拒绝后续请求；持久化失败必须返回明确错误。
func (s *CredentialStore) Revoke(agentID string, now time.Time) error {
	return s.RevokeWithOperationID(agentID, now, "")
}

// RevokeWithOperationID 将审计操作 ID 与撤销状态在同一持久化事务中提交。
func (s *CredentialStore) RevokeWithOperationID(agentID string, now time.Time, operationID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.byAgent[agentID]) == 0 {
		return fmt.Errorf("Agent %s 不存在", agentID)
	}
	return s.mutateLocked("撤销 Agent 凭据", func(f *credentialFile) error {
		found := false
		for i := range f.Agents {
			if f.Agents[i].AgentID != agentID {
				continue
			}
			found = true
			f.Agents[i].Enabled = false
			f.Agents[i].RevokedAt = now
			f.Agents[i].UpdatedAt = now
			if operationID != "" {
				f.Agents[i].LastOperationID = operationID
			}
		}
		if !found {
			return fmt.Errorf("Agent %s 不存在", agentID)
		}
		return nil
	})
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
		cp := *c
		cp.LastOperationID = ""
		out = append(out, cp)
	}
	return out
}

// Fingerprint 返回指定 Agent 当前凭据快照的 SHA-256，用于审计恢复核对；忽略 LastSeen 统计字段，不输出 TokenHash 或明文 Token。
func (s *CredentialStore) Fingerprint(agentID string) string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	records := make([]AgentCredential, 0, len(s.byAgent[agentID]))
	for _, c := range s.byAgent[agentID] {
		cp := *c
		cp.LastSeen = time.Time{} // 认证活动不是凭据变更，不得制造审计恢复指纹漂移。
		records = append(records, cp)
	}
	s.mu.RUnlock()
	sort.Slice(records, func(i, j int) bool { return records[i].TokenHash < records[j].TokenHash })
	data, err := json.Marshal(records)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// OperationCommitted 仅当既有权威磁盘库中的目标 Agent 记录携带同一操作 ID 时返回 true。
func (s *CredentialStore) OperationCommitted(agentID, operationID string) bool {
	if s == nil || operationID == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.byAgent[agentID] {
		if c.LastOperationID == operationID {
			return true
		}
	}
	return false
}

// LoadedFromDisk 指示启动时是否读到了权威数据库，而非在文件缺失时由 seed 重建。
func (s *CredentialStore) LoadedFromDisk() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadedFromDisk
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
