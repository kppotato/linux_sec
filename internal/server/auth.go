package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Role 身份角色：Agent 与管理端严格分离，Agent Token 绝不获得管理端权限。
type Role string

const (
	RoleAgent      Role = "agent"
	RoleAdmin      Role = "admin"
	RoleSuperAdmin Role = "superadmin"
)

// Principal 认证主体。
type Principal struct {
	Subject   string `json:"subject"`
	Role      Role   `json:"role"`
	AgentID   string `json:"agent_id,omitempty"`
	TokenHash string `json:"-"`
}

// AuthManager 统一身份认证：Agent 凭据与管理端凭据分表存储，均只保存 Token 哈希。
type AuthManager struct {
	mu          sync.RWMutex
	agentCreds  *CredentialStore
	adminCreds  map[string]Principal // hash -> Principal(RoleAdmin/RoleSuperAdmin)
	enforceMTLS bool                 // 生产模式强制客户端证书身份与 Token 身份一致
}

// SetEnforceMTLS 开启 mTLS 证书身份绑定：证书 CN 必须等于 AgentID 或管理员 Subject。
func (am *AuthManager) SetEnforceMTLS(v bool) {
	if am == nil {
		return
	}
	am.mu.Lock()
	am.enforceMTLS = v
	am.mu.Unlock()
}

func (am *AuthManager) mtlsEnabled() bool {
	if am == nil {
		return false
	}
	am.mu.RLock()
	defer am.mu.RUnlock()
	return am.enforceMTLS
}

// parseAgentTokens 沿用既有 --token / --token-file 解析（仅用于 Agent 上报身份）。
func parseAgentTokens(token, tokenFile string) ([]string, error) {
	return parseTokens(token, tokenFile)
}

// NewAuthManager 构建身份管理器：
//   - agentCreds：Agent 独立凭据库（含 AgentID 绑定与禁用/撤销状态）；
//   - adminSpecs：管理端凭据，格式 "user:role:token"、"user:token" 或纯 "token"（默认 admin 角色）。
//
// 不允许 Agent Token 与管理员 Token 复用，不允许配置空凭据，也不允许明文 Token 出现在任何日志中。
func NewAuthManager(agentCreds *CredentialStore, adminSpecs []string) (*AuthManager, error) {
	am := &AuthManager{
		agentCreds: agentCreds,
		adminCreds: map[string]Principal{},
	}
	agentHashes := map[string]bool{}
	if agentCreds != nil {
		for _, h := range agentCreds.Hashes() {
			agentHashes[h] = true
		}
	}
	adminHashes := map[string]string{}
	for _, spec := range adminSpecs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		subject, role, tok, err := parseAdminSpec(spec)
		if err != nil {
			return nil, err
		}
		h := hashToken(tok)
		if agentHashes[h] {
			return nil, fmt.Errorf("管理端凭据不得与 Agent 凭据复用（主体 %q）", subject)
		}
		if prev, exists := adminHashes[h]; exists {
			return nil, fmt.Errorf("管理员与超级管理员不得使用相同 Token（主体 %q 与 %q）", prev, subject)
		}
		adminHashes[h] = subject
		am.adminCreds[h] = Principal{Subject: subject, Role: role, TokenHash: h}
	}
	// 动态注册/自动绑定时同样禁止与管理员 Token 冲突。
	if agentCreds != nil {
		agentCreds.SetTokenGuard(func(h string) error {
			if subject, exists := adminHashes[h]; exists {
				return fmt.Errorf("Token 与管理员凭据 %q 冲突", subject)
			}
			return nil
		})
	}
	return am, nil
}

// parseAdminSpec 解析管理端凭据：user:role:token / user:token / token。
func parseAdminSpec(spec string) (subject string, role Role, token string, err error) {
	parts := strings.SplitN(spec, ":", 3)
	switch len(parts) {
	case 1:
		subject, role, token = "admin", RoleAdmin, strings.TrimSpace(parts[0])
	case 2:
		subject, role, token = strings.TrimSpace(parts[0]), RoleAdmin, strings.TrimSpace(parts[1])
	case 3:
		subject = strings.TrimSpace(parts[0])
		role = Role(strings.TrimSpace(parts[1]))
		token = strings.TrimSpace(parts[2])
	default:
		return "", "", "", fmt.Errorf("管理端凭据格式错误（应为 user:role:token）")
	}
	if subject == "" || token == "" {
		return "", "", "", errors.New("管理端凭据缺少用户名或 Token")
	}
	if role != RoleAdmin && role != RoleSuperAdmin {
		return "", "", "", fmt.Errorf("未知管理端角色 %q（仅支持 admin / superadmin）", role)
	}
	return subject, role, token, nil
}

// parseAdminSpecs 解析 --admin-token / --admin-token-file / --superadmin-token(-file)。
func parseAdminSpecs(adminToken, adminFile, superToken, superFile string) ([]string, error) {
	var out []string
	addRaw := func(s string, role Role) {
		for _, item := range strings.Split(s, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if role == RoleSuperAdmin && !strings.Contains(item, ":") {
				out = append(out, "superadmin:superadmin:"+item)
			} else {
				out = append(out, item)
			}
		}
	}
	addFile := func(path string, role Role) error {
		if path == "" {
			return nil
		}
		data, err := readPrivateFile(path)
		if err != nil {
			return fmt.Errorf("读取管理端凭据文件 %s 失败: %w", path, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if role == RoleSuperAdmin && !strings.Contains(line, ":") {
				out = append(out, "superadmin:superadmin:"+line)
			} else {
				out = append(out, line)
			}
		}
		return nil
	}
	addRaw(adminToken, RoleAdmin)
	if err := addFile(adminFile, RoleAdmin); err != nil {
		return nil, err
	}
	addRaw(superToken, RoleSuperAdmin)
	if err := addFile(superFile, RoleSuperAdmin); err != nil {
		return nil, err
	}
	return out, nil
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// AuthenticateAgent 校验 Agent 请求 Token 与请求体 AgentID 的一致性，
// 并返回细粒度结果，便于审计与拒绝伪造其他主机。
func (am *AuthManager) AuthenticateAgent(r *http.Request, bodyAgentID string) (Principal, AuthResult) {
	if am == nil || am.agentCreds == nil {
		return Principal{}, AuthInvalidToken
	}
	if am.mtlsEnabled() {
		cert, ok := verifiedClientCert(r)
		if !ok || cert.Subject.CommonName != bodyAgentID {
			return Principal{}, AuthCertMismatch
		}
	}
	return am.agentCreds.Authenticate(requestToken(r), bodyAgentID, time.Now())
}

// AdminPrincipal 校验管理端请求凭据（仅接受 Authorization: Bearer 或 Basic，绝不接受 Agent Token）。
func (am *AuthManager) AdminPrincipal(r *http.Request) (Principal, bool) {
	if am == nil {
		return Principal{}, false
	}
	tok := requestAdminToken(r)
	if tok != "" {
		if p, ok := am.lookupAdmin(hashToken(tok)); ok {
			return p, true
		}
	}
	// Basic Auth 的密码部分为 Token，支持浏览器原生登录 Web 管理页。
	if user, pass, ok := requestBasicAuth(r); ok {
		if p, ok := am.lookupAdmin(hashToken(pass)); ok && p.Subject == user {
			return p, true
		}
	}
	return Principal{}, false
}

func (am *AuthManager) lookupAdmin(h string) (Principal, bool) {
	am.mu.RLock()
	defer am.mu.RUnlock()
	p, ok := am.adminCreds[h]
	return p, ok
}

// AdminCount 返回管理端凭据数量（仅用于启动校验与测试）。
func (am *AuthManager) AdminCount() int {
	if am == nil {
		return 0
	}
	am.mu.RLock()
	defer am.mu.RUnlock()
	return len(am.adminCreds)
}

// AgentCount 返回 Agent 凭据数量。
func (am *AuthManager) AgentCount() int {
	if am == nil || am.agentCreds == nil {
		return 0
	}
	return am.agentCreds.Count()
}

func requestAdminToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func requestBasicAuth(r *http.Request) (user, pass string, ok bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(h), "basic ") {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[6:]))
	if err != nil {
		return "", "", false
	}
	user, pass, ok = strings.Cut(string(raw), ":")
	return user, pass, ok
}

// requireRole 生成管理端鉴权中间件：未认证 401，已认证但角色不足 403。
func (am *AuthManager) requireRole(min Role, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := am.AdminPrincipal(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="sentinel-admin", charset="UTF-8"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if !roleAtLeast(p.Role, min) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		if am.mtlsEnabled() {
			cert, ok := verifiedClientCert(r)
			if !ok || cert.Subject.CommonName != p.Subject {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "certificate_identity_mismatch"})
				return
			}
		}
		next(w, withPrincipal(r, p))
	}
}

func roleAtLeast(role, min Role) bool {
	return roleRank(role) >= roleRank(min) && roleRank(min) >= roleRank(RoleAdmin)
}

func roleRank(role Role) int {
	switch role {
	case RoleSuperAdmin:
		return 3
	case RoleAdmin:
		return 2
	case RoleAgent:
		return 1
	default:
		return 0
	}
}

// principalFromContext 通过请求上下文传递已认证主体，避免重复解析 Token。
type principalKey struct{}

func withPrincipal(r *http.Request, p Principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
}

func currentPrincipal(r *http.Request) Principal {
	p, _ := r.Context().Value(principalKey{}).(Principal)
	return p
}
