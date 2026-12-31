package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
	"mtime.com/linux_Sentinel_Sec/internal/web"
)

// Options 服务端启动参数。
type Options struct {
	Listen       string
	DataDir      string
	Token        string
	TokenFile    string
	MaxReports   int
	OnlineWindow time.Duration

	// 管理端独立凭据（与 Agent Token 严格分离）。
	AdminToken          string
	AdminTokenFile      string
	SuperAdminToken     string
	SuperAdminTokenFile string
	// AgentCredentialFile 独立 Agent 凭据文件（每行 agentID:token，0600）。
	// 配置后启用严格 AgentID 绑定，不再自动登记未知 Token。
	AgentCredentialFile string

	// 运行模式：production（默认，强制 HTTPS+mTLS） / development（仅本机开发测试）。
	Mode string

	// 传输安全：生产强制 HTTPS / mTLS；仅 development 模式允许 --allow-insecure-http 且仅 loopback。
	AllowInsecureHTTP bool
	TLSCert           string // --tls-cert：服务端证书（PEM）
	TLSKey            string // --tls-key：服务端私钥（PEM）
	ClientCA          string // --client-ca：开启 mTLS 并校验客户端证书的 CA（PEM）
	ClientCRL         string // --client-crl：可选客户端证书吊销列表（PEM）
}

type httpConnTracker struct {
	mu    sync.Mutex
	cond  *sync.Cond
	conns map[net.Conn]struct{}
}

func newHTTPConnTracker() *httpConnTracker {
	tracker := &httpConnTracker{conns: make(map[net.Conn]struct{})}
	tracker.cond = sync.NewCond(&tracker.mu)
	return tracker
}

func (t *httpConnTracker) ConnState(conn net.Conn, state http.ConnState) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch state {
	case http.StateNew:
		t.conns[conn] = struct{}{}
	case http.StateClosed, http.StateHijacked:
		delete(t.conns, conn)
		t.cond.Broadcast()
	}
}

func (t *httpConnTracker) Wait() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for len(t.conns) > 0 {
		t.cond.Wait()
	}
}

// shutdownHTTPServer closes the listener, force-closes remaining connections on timeout,
// and waits for every accepted connection to finish before storage may be closed.
func shutdownHTTPServer(srv *http.Server, serveDone <-chan struct{}, tracker *httpConnTracker, timeout time.Duration, stderr io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	shutdownErr := srv.Shutdown(ctx)
	cancel()
	if shutdownErr != nil {
		fmt.Fprintf(stderr, "[server] HTTP 优雅关闭失败，执行强制关闭: %v\n", shutdownErr)
		shutdownErr = fmt.Errorf("HTTP 优雅关闭失败: %w", shutdownErr)
		if err := srv.Close(); err != nil {
			shutdownErr = errors.Join(shutdownErr, fmt.Errorf("强制关闭 HTTP 服务失败: %w", err))
		}
	}
	<-serveDone
	if tracker != nil {
		tracker.Wait()
	}
	return shutdownErr
}

func closeAnomalyStoreOnExit(astore *AnomalyStore, exitCode int, stderr io.Writer) int {
	if astore == nil {
		return exitCode
	}
	if err := astore.Close(); err != nil {
		fmt.Fprintf(stderr, "[server] 退出时入侵记录最终刷盘失败（数据可能未持久化）: %v\n", err)
		if exitCode == 0 {
			return 1
		}
	}
	return exitCode
}

// Execute 解析参数并启动服务端；退出时最终刷盘失败会返回非零状态。
func Execute(args []string) (exitCode int) {
	fs := flag.NewFlagSet("sentinel server", flag.ContinueOnError)
	var opt Options
	fs.StringVar(&opt.Listen, "listen", envOr("SENTINEL_LISTEN", ":8443"), "监听地址，如 :8443 或 127.0.0.1:8443")
	fs.StringVar(&opt.DataDir, "data", envOr("SENTINEL_DATA", "./data"), "数据目录（Agent 档案、报告、凭据与审计 JSON）")
	fs.StringVar(&opt.Token, "token", envOr("SENTINEL_TOKEN", ""), "Agent 上报鉴权 Token（轮换期支持逗号分隔多个；首次使用自动绑定一个 AgentID）")
	fs.StringVar(&opt.TokenFile, "token-file", envOr("SENTINEL_TOKEN_FILE", ""), "Agent Token 文件（每行一个，# 注释；与 --token 合并生效）")
	fs.StringVar(&opt.AgentCredentialFile, "agent-credentials", envOr("SENTINEL_AGENT_CREDENTIALS", ""), "独立 Agent 凭据文件（每行 agentID:token，0600；启用后严格绑定 AgentID）")
	fs.StringVar(&opt.AdminToken, "admin-token", envOr("SENTINEL_ADMIN_TOKEN", ""), "普通管理员 Token（格式 token / user:token / user:admin:token）")
	fs.StringVar(&opt.AdminTokenFile, "admin-token-file", envOr("SENTINEL_ADMIN_TOKEN_FILE", ""), "普通管理员凭据文件（每行一条，0600）")
	fs.StringVar(&opt.SuperAdminToken, "superadmin-token", envOr("SENTINEL_SUPERADMIN_TOKEN", ""), "超级管理员 Token（可关闭事件、管理凭据、查看审计）")
	fs.StringVar(&opt.SuperAdminTokenFile, "superadmin-token-file", envOr("SENTINEL_SUPERADMIN_TOKEN_FILE", ""), "超级管理员凭据文件（每行一条，0600）")
	fs.StringVar(&opt.TLSCert, "tls-cert", envOr("SENTINEL_TLS_CERT", ""), "启用 HTTPS 的服务端证书文件（PEM），需与 --tls-key 同时配置")
	fs.StringVar(&opt.TLSKey, "tls-key", envOr("SENTINEL_TLS_KEY", ""), "启用 HTTPS 的服务端私钥文件（PEM）")
	fs.StringVar(&opt.ClientCA, "client-ca", envOr("SENTINEL_CLIENT_CA", ""), "客户端 CA 文件（PEM）：开启 mTLS，要求并校验客户端证书")
	fs.StringVar(&opt.ClientCRL, "client-crl", envOr("SENTINEL_CLIENT_CRL", ""), "客户端证书吊销列表（PEM；需同时配置 --client-ca；更新后重启服务生效）")
	fs.StringVar(&opt.Mode, "mode", envOr("SENTINEL_MODE", "production"), "运行模式：production（强制 HTTPS+mTLS）或 development（仅本机开发测试）")
	fs.BoolVar(&opt.AllowInsecureHTTP, "allow-insecure-http", false, "仅 development 模式且绑定 127.0.0.1/::1 时允许明文 HTTP")
	fs.IntVar(&opt.MaxReports, "max-reports", 50, "每个 Agent 保留的历史报告数")
	fs.DurationVar(&opt.OnlineWindow, "online-window", 15*time.Minute, "超过该时间未上报视为离线")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "sentinel server —— 主机安全巡检服务端（接收 Agent 上报 + 存储 + REST API + Web 展示）\n\n用法:\n  sentinel server [参数]\n\n参数:\n")
		fs.PrintDefaults()
		fmt.Fprintln(os.Stderr, "\n示例:\n  sentinel server --listen :8443 --data /var/lib/sentinel \\\n    --agent-credentials /etc/sentinel/agents.txt \\\n    --admin-token-file /etc/sentinel/admins.txt \\\n    --superadmin-token-file /etc/sentinel/superadmins.txt \\\n    --tls-cert /etc/sentinel/server.pem --tls-key /etc/sentinel/server-key.pem --client-ca /etc/sentinel/ca.pem")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if err := validateProductionCredentialSources(opt); err != nil {
		fmt.Fprintf(os.Stderr, "[server] 凭据来源错误: %v\n", err)
		return 2
	}

	// 生产强制鉴权：Agent 凭据与管理端凭据均必须显式配置，不允许弱口令或无鉴权运行。
	agentTokens, err := parseAgentTokens(opt.Token, opt.TokenFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[server] Agent Token 配置错误: %v\n", err)
		return 2
	}
	var seedLines []string
	if opt.AgentCredentialFile != "" {
		data, err := readPrivateFile(opt.AgentCredentialFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[server] 读取 --agent-credentials 失败: %v\n", err)
			return 2
		}
		seedLines = strings.Split(string(data), "\n")
	} else {
		for _, tok := range agentTokens {
			if len(tok) < 16 {
				fmt.Fprintln(os.Stderr, "[server] Agent Token 长度至少 16 字节，禁止弱口令")
				return 2
			}
			seedLines = append(seedLines, "pending:"+tok)
		}
	}
	if len(seedLines) == 0 {
		fmt.Fprintln(os.Stderr, "[server] 必须配置 --token/--token-file 或 --agent-credentials，不允许无鉴权运行")
		return 2
	}
	adminSpecs, err := parseAdminSpecs(opt.AdminToken, opt.AdminTokenFile, opt.SuperAdminToken, opt.SuperAdminTokenFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[server] 管理端凭据配置错误: %v\n", err)
		return 2
	}
	if len(adminSpecs) == 0 {
		fmt.Fprintln(os.Stderr, "[server] 必须配置 --admin-token(-file) 或 --superadmin-token(-file)，不允许无鉴权管理端")
		return 2
	}
	for _, spec := range adminSpecs {
		_, _, tok, err := parseAdminSpec(spec)
		if err == nil && len(tok) < 16 {
			fmt.Fprintln(os.Stderr, "[server] 管理端 Token 长度至少 16 字节，禁止弱口令")
			return 2
		}
	}

	tlsCfg, useTLS, err := validateTransportOptions(&opt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[server] %v\n", err)
		return 2
	}
	if err := ensurePrivateDirectory(opt.DataDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "[server] 服务端数据目录不安全: %v\n", err)
		return 1
	}

	store, err := NewStore(opt.DataDir, opt.MaxReports, opt.OnlineWindow)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[server] 初始化存储失败: %v\n", err)
		return 1
	}
	astore, err := NewAnomalyStore(opt.DataDir, opt.OnlineWindow)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[server] 初始化异常存储失败: %v\n", err)
		return 1
	}
	defer func() {
		exitCode = closeAnomalyStoreOnExit(astore, exitCode, os.Stderr)
	}()

	// 权威凭据库统一落在受控 0700 数据目录；--agent-credentials 仅作首次初始化种子。
	credPath := filepath.Join(opt.DataDir, "agent-credentials.json")
	creds, err := NewCredentialStore(credPath, seedLines, opt.AgentCredentialFile == "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[server] 初始化 Agent 凭据库失败: %v\n", err)
		return 1
	}
	am, err := NewAuthManager(creds, adminSpecs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[server] 初始化认证管理器失败: %v\n", err)
		return 1
	}
	mtlsOn := useTLS && opt.ClientCA != ""
	am.SetEnforceMTLS(mtlsOn)
	log.Printf("[server] 安全配置状态: mode=%s transport=%s mtls_identity_binding=%t crl_revocation=%t allow_insecure_http=%t",
		opt.Mode, securityTransportName(useTLS, mtlsOn, opt.AllowInsecureHTTP), mtlsOn, opt.ClientCRL != "", opt.AllowInsecureHTTP)
	audit, err := NewAuditLog(filepath.Join(opt.DataDir, "security-audit.jsonl"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "[server] 初始化安全审计日志失败: %v\n", err)
		return 1
	}
	if astore != nil {
		astore.SetAuditLog(audit)
	}
	// 启动恢复核对只结清可证明已提交/未执行的操作；mismatch/unknown 保持 pending 并拒绝启动。
	resolved, err := reconcileStartupAudit(audit, astore, creds)
	if err != nil {
		warnSecurity("审计恢复核对失败，拒绝启动以避免关键操作处于未核实状态: %v", err)
		return 1
	}
	if resolved > 0 {
		log.Printf("[server] 审计恢复核对完成: 确认 %d 条关键操作结果", resolved)
	}

	connTracker := newHTTPConnTracker()
	srv := &http.Server{
		Addr:              opt.Listen,
		Handler:           NewHandlerWithAuth(store, astore, am, audit),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         tlsCfg,
		ConnState:         connTracker.ConnState,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	serveDone := make(chan struct{})
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	go func() {
		defer close(serveDone)
		if useTLS {
			mode := "HTTPS"
			if tlsCfg.ClientAuth == tls.RequireAndVerifyClientCert {
				mode = "HTTPS + mTLS（校验客户端证书）"
			}
			log.Printf("[server] 监听 %s（%s），数据目录 %s，展示页面 %s://%s/，Agent 凭据 %d，管理员凭据 %d",
				opt.Listen, mode, opt.DataDir, scheme, displayAddr(opt.Listen), am.AgentCount(), am.AdminCount())
			errCh <- srv.ListenAndServeTLS("", "")
			return
		}
		log.Printf("[server] 监听 %s（仅本机开发：明文 HTTP），数据目录 %s，展示页面 http://%s/，Agent 凭据 %d，管理员凭据 %d",
			opt.Listen, opt.DataDir, displayAddr(opt.Listen), am.AgentCount(), am.AdminCount())
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		log.Println("[server] 收到退出信号，正在关闭...")
		if err := shutdownHTTPServer(srv, serveDone, connTracker, 5*time.Second, os.Stderr); err != nil {
			fmt.Fprintf(os.Stderr, "[server] HTTP 服务强制关闭后已等待所有请求结束: %v\n", err)
			return 1
		}
		return 0
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "[server] 监听服务异常退出: %v\n", err)
			if shutdownErr := shutdownHTTPServer(srv, serveDone, connTracker, 5*time.Second, os.Stderr); shutdownErr != nil {
				fmt.Fprintf(os.Stderr, "[server] HTTP 关闭异常: %v\n", shutdownErr)
			}
			return 1
		}
		if shutdownErr := shutdownHTTPServer(srv, serveDone, connTracker, 5*time.Second, os.Stderr); shutdownErr != nil {
			fmt.Fprintf(os.Stderr, "[server] HTTP 关闭异常: %v\n", shutdownErr)
			return 1
		}
		return 0
	}
}

// NewHandler 组装路由（便于测试）：token 仅用于 Agent 上报，不提供管理端权限；
// 管理端凭据需通过 NewHandlerWithAuth 显式注入，避免隐式弱口令管理员。
func NewHandler(store *Store, astore *AnomalyStore, token string) http.Handler {
	return NewHandlerWithTokens(store, astore, token, "")
}

// NewHandlerWithTokens 兼容包装：agentTokens 支持逗号分隔多个，adminSpec 为管理端凭据规格
// （格式同 --admin-token / --superadmin-token，支持逗号分隔多个）。
func NewHandlerWithTokens(store *Store, astore *AnomalyStore, token, adminSpec string) http.Handler {
	agentTokens, _ := parseTokens(token, "")
	var seed []string
	for _, tok := range agentTokens {
		seed = append(seed, "pending:"+tok)
	}
	creds, _ := NewCredentialStore("", seed, true)
	var adminSpecs []string
	for _, s := range strings.Split(adminSpec, ",") {
		if s = strings.TrimSpace(s); s != "" {
			adminSpecs = append(adminSpecs, s)
		}
	}
	am, _ := NewAuthManager(creds, adminSpecs)
	return NewHandlerWithAuth(store, astore, am, nil)
}

// NewHandlerWithAuth 组装完整鉴权路由：所有管理端 API 与 Web 页面必须持有管理员凭据，
// Agent 上报必须持有与请求体 AgentID 绑定的独立 Agent 凭据。
func NewHandlerWithAuth(store *Store, astore *AnomalyStore, am *AuthManager, audit *AuditLog) http.Handler {
	mux := http.NewServeMux()

	// Agent 上报：先缓冲并提取请求体 agent_id，再做 Token → AgentID 绑定校验。
	agentAuth := func(limit int64, next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			data, err := bufferedBody(w, r, limit)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body: " + err.Error()})
				return
			}
			var probe struct {
				AgentID string `json:"agent_id"`
			}
			if err := json.Unmarshal(data, &probe); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
				return
			}
			p, res := am.AuthenticateAgent(r, strings.TrimSpace(probe.AgentID))
			if res != AuthOK {
				code := http.StatusUnauthorized
				switch res {
				case AuthAgentMismatch, AuthDisabled, AuthRevoked, AuthExpired, AuthTokenConflict, AuthCertMismatch:
					code = http.StatusForbidden
				}
				if audit != nil && (res == AuthAgentMismatch || res == AuthDisabled || res == AuthRevoked) {
					_, _ = audit.Append(AuditEvent{
						Actor:      probe.AgentID,
						Action:     "agent.report.denied",
						Target:     probe.AgentID,
						Result:     string(res),
						Source:     r.Method + " " + r.URL.Path,
						RemoteAddr: r.RemoteAddr,
					})
				}
				writeJSON(w, code, map[string]string{"error": string(res)})
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(data))
			next(w, withPrincipal(r, p))
		}
	}

	// ---- Agent 上报：心跳 + 异常事件（主路径） ----
	mux.HandleFunc("POST /api/v1/agent/heartbeat", agentAuth(1<<20, func(w http.ResponseWriter, r *http.Request) {
		handleHeartbeat(astore, w, r)
	}))
	// 独立轻量健康通道：仅携带 Agent 自身安全状态与最小采集摘要，与主上报/异常/入侵链路解耦。
	mux.HandleFunc("POST /api/v1/agent/health", agentAuth(64<<10, func(w http.ResponseWriter, r *http.Request) {
		handleAgentHealthBeacon(astore, w, r)
	}))
	mux.HandleFunc("POST /api/v1/agent/anomaly", agentAuth(8<<20, func(w http.ResponseWriter, r *http.Request) {
		handleAnomaly(astore, w, r)
	}))
	mux.HandleFunc("POST /api/v1/agent/incident", agentAuth(8<<20, func(w http.ResponseWriter, r *http.Request) {
		handleIncident(astore, w, r)
	}))
	// 旧版全量报告上报（Agent --full-report 调试模式保留）
	mux.HandleFunc("POST /api/v1/agent/report", agentAuth(32<<20, func(w http.ResponseWriter, r *http.Request) {
		handleReport(store, w, r)
	}))

	// ---- 管理端 API：全部鉴权，GET 不豁免 ----
	mux.HandleFunc("GET /api/v1/overview", am.requireRole(RoleAdmin, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, astore.Overview())
	}))
	mux.HandleFunc("GET /api/v1/agents", am.requireRole(RoleAdmin, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"hosts": astore.ListHosts()})
	}))
	mux.HandleFunc("GET /api/v1/agents/{id}", am.requireRole(RoleAdmin, func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		h, recs, ok := astore.GetHost(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "host not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"host": h, "anomalies": recs})
	}))
	mux.HandleFunc("GET /api/v1/anomalies", am.requireRole(RoleAdmin, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit := 200
		if v := q.Get("limit"); v != "" {
			fmt.Sscanf(v, "%d", &limit)
		}
		list := astore.ListAnomalies(q.Get("status"), q.Get("severity"), q.Get("agent"), q.Get("q"), limit)
		writeJSON(w, http.StatusOK, map[string]any{"anomalies": list, "total": len(list)})
	}))
	mux.HandleFunc("GET /api/v1/incidents", am.requireRole(RoleAdmin, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit := 200
		if v := q.Get("limit"); v != "" {
			fmt.Sscanf(v, "%d", &limit)
		}
		list := astore.ListIncidents(q.Get("agent"), q.Get("state"), q.Get("severity"), q.Get("q"), limit)
		writeJSON(w, http.StatusOK, map[string]any{"incidents": list, "total": len(list)})
	}))
	mux.HandleFunc("GET /api/v1/incidents/{id}", am.requireRole(RoleAdmin, func(w http.ResponseWriter, r *http.Request) {
		n, ok := astore.GetIncident(r.URL.Query().Get("agent"), r.PathValue("id"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "incident not found"})
			return
		}
		writeJSON(w, http.StatusOK, n)
	}))
	mux.HandleFunc("POST /api/v1/incidents/{id}/close", am.requireRole(RoleSuperAdmin, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Agent  string `json:"agent"`
			Reason string `json:"reason"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		actor := currentPrincipal(r)
		agentID := r.URL.Query().Get("agent")
		if agentID == "" {
			agentID = body.Agent
		}
		id := r.PathValue("id")
		before, found := astore.GetIncident(agentID, id)
		if !found {
			writeAudit(audit, AuditEvent{
				Actor: actor.Subject, Role: actor.Role, Action: "incident.close",
				Target: agentID, IncidentID: id, Reason: body.Reason, Result: "not_found",
				Source: r.Method + " " + r.URL.Path, RemoteAddr: r.RemoteAddr,
			})
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "incident not found"})
			return
		}
		// 审计 intent 必须先落盘；审计不可写时绝不允许修改业务状态。
		opID, ok := auditBegin(w, audit, AuditEvent{
			Actor: actor.Subject, Role: actor.Role, Action: "incident.close",
			Target: agentID, IncidentID: id, Before: before.State, Reason: body.Reason,
			Source: r.Method + " " + r.URL.Path, RemoteAddr: r.RemoteAddr,
		})
		if !ok {
			return
		}
		// 操作人强制取已认证主体，忽略请求体中的 by 字段，防止伪造审计记录。
		n, closed, closeErr := astore.CloseIncident(agentID, id, actor.Subject, body.Reason, opID)
		if closeErr != nil {
			warnSecurity("事件关闭持久化失败: agent=%s incident=%s err=%v", agentID, id, closeErr)
			if errors.Is(closeErr, errIncidentPersistenceIndeterminate) {
				// 保留未完成 intent，启动时依据磁盘状态执行 Reconcile。
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "incident persistence outcome unknown; reconcile required", "op_id": opID})
				return
			}
			if auditCompleteQuiet(audit, opID, before.State, "failed", "incident state persistence failed") != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "incident persistence and audit completion failed; reconcile required", "op_id": opID})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "incident state persistence failed"})
			return
		}
		if !closed {
			if auditCompleteQuiet(audit, opID, before.State, "failed", "incident not found") != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit completion failed; reconcile required", "op_id": opID})
				return
			}
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "incident not found"})
			return
		}
		auditFinish(w, audit, opID, n.State, "success", "", map[string]any{"ok": true, "incident": n})
	}))

	// ---- 旧版全量报告查询（调试/兼容保留） ----
	mux.HandleFunc("GET /api/v1/agents/{id}/reports", am.requireRole(RoleAdmin, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"reports": store.ListReports(r.PathValue("id"))})
	}))
	mux.HandleFunc("GET /api/v1/reports/{reportID}", am.requireRole(RoleAdmin, func(w http.ResponseWriter, r *http.Request) {
		rep, err := store.GetReport(r.URL.Query().Get("agent"), r.PathValue("reportID"))
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "report not found"})
			return
		}
		writeJSON(w, http.StatusOK, rep)
	}))
	mux.HandleFunc("GET /api/v1/findings", am.requireRole(RoleAdmin, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit := 200
		if v := q.Get("limit"); v != "" {
			fmt.Sscanf(v, "%d", &limit)
		}
		list := store.SearchFindings(q.Get("severity"), q.Get("check"), q.Get("agent"), q.Get("q"), limit)
		writeJSON(w, http.StatusOK, map[string]any{"findings": list, "total": len(list)})
	}))

	// ---- 管理端凭据与安全审计（仅超级管理员） ----
	mux.HandleFunc("GET /api/v1/admin/credentials", am.requireRole(RoleSuperAdmin, func(w http.ResponseWriter, r *http.Request) {
		list := []AgentCredential{}
		if am.agentCreds != nil {
			list = am.agentCreds.List()
		}
		writeJSON(w, http.StatusOK, map[string]any{"credentials": list, "total": len(list)})
	}))
	mux.HandleFunc("POST /api/v1/admin/credentials/{action}", am.requireRole(RoleSuperAdmin, func(w http.ResponseWriter, r *http.Request) {
		registerCredentialAction(w, r, am, audit, r.PathValue("action"))
	}))
	mux.HandleFunc("GET /api/v1/admin/audit", am.requireRole(RoleSuperAdmin, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit := 200
		if v := q.Get("limit"); v != "" {
			fmt.Sscanf(v, "%d", &limit)
		}
		list, err := audit.ListWithError(limit, q.Get("action"), q.Get("actor"))
		if err != nil {
			warnSecurity("审计查询失败（不将损坏日志视为空日志）: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": list, "total": len(list)})
	}))

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "time": time.Now()})
	})
	// Web 管理页面同样受管理员鉴权保护；浏览器通过 Basic Auth 登录。
	wh := web.Handler()
	mux.HandleFunc("/", am.requireRole(RoleAdmin, wh.ServeHTTP))

	return loggingMiddleware(mux)
}

func writeAudit(audit *AuditLog, ev AuditEvent) {
	if audit == nil {
		return
	}
	if _, err := audit.Append(ev); err != nil {
		warnSecurity("写入安全审计失败: %v", err)
	}
}

// auditBegin 写入关键操作的 intent 记录；失败时拒绝执行业务操作。
func auditBegin(w http.ResponseWriter, audit *AuditLog, base AuditEvent) (string, bool) {
	if audit == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit log unavailable"})
		return "", false
	}
	opID, err := audit.Begin(base)
	if err != nil {
		warnSecurity("审计 intent 写入失败，拒绝执行关键操作: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit intent failed"})
		return "", false
	}
	return opID, true
}

func auditCompleteQuiet(audit *AuditLog, opID, after, result, detail string) error {
	if audit == nil {
		return nil
	}
	if err := audit.Complete(opID, after, result, detail); err != nil {
		warnSecurity("审计 complete 写入失败（操作需启动恢复核对）: op=%s err=%v", opID, err)
		return err
	}
	return nil
}

// auditFinish 写入完成审计；若完成审计失败则明确告知操作已提交且需核对，绝不静默返回成功。
func auditFinish(w http.ResponseWriter, audit *AuditLog, opID, after, result, detail string, okBody any) {
	if err := auditCompleteQuiet(audit, opID, after, result, detail); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error":  "audit completion failed; operation committed, reconcile required",
			"op_id":  opID,
			"status": after,
		})
		return
	}
	writeJSON(w, http.StatusOK, okBody)
}

func registerCredentialAction(w http.ResponseWriter, r *http.Request, am *AuthManager, audit *AuditLog, action string) {
	if am == nil || am.agentCreds == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "credential store unavailable"})
		return
	}
	var body struct {
		AgentID string `json:"agent_id"`
		Token   string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	body.AgentID = strings.TrimSpace(body.AgentID)
	actor := currentPrincipal(r)
	opID, ok := auditBegin(w, audit, AuditEvent{
		Actor: actor.Subject, Role: actor.Role, Action: "credential." + action,
		Target: body.AgentID, Before: am.agentCreds.Fingerprint(body.AgentID),
		Source: r.Method + " " + r.URL.Path, RemoteAddr: r.RemoteAddr,
	})
	if !ok {
		return
	}
	now := time.Now()
	var result, tok, after string
	var err error
	switch action {
	case "register", "rotate":
		tok, err = am.agentCreds.RegisterWithOperationID(body.AgentID, strings.TrimSpace(body.Token), now, 5*time.Minute, opID)
		result = action + "_success"
		if err == nil {
			after = "credential_active"
		}
	case "disable":
		err = am.agentCreds.SetEnabledWithOperationID(body.AgentID, false, now, opID)
		result = "disable_success"
		if err == nil {
			after = "disabled"
		}
	case "enable":
		err = am.agentCreds.SetEnabledWithOperationID(body.AgentID, true, now, opID)
		result = "enable_success"
		if err == nil {
			after = "enabled"
		}
	case "revoke":
		err = am.agentCreds.RevokeWithOperationID(body.AgentID, now, opID)
		result = "revoke_success"
		if err == nil {
			after = "revoked"
		}
	default:
		if auditCompleteQuiet(audit, opID, "", "failed", "unknown action") != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit completion failed; reconcile required", "op_id": opID})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown action"})
		return
	}
	if err != nil {
		if auditCompleteQuiet(audit, opID, "", "failed", err.Error()) != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "credential operation failed and audit completion failed; reconcile required", "op_id": opID})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	resp := map[string]any{"ok": true, "agent_id": body.AgentID, "action": action}
	if tok != "" {
		// 明文 Token 仅通过本次 API 响应返回，不写入日志或审计记录。
		resp["token"] = tok
	}
	if err := auditCompleteQuiet(audit, opID, after, result, ""); err != nil {
		// 注册/轮换已提交时，即使 complete 落盘失败也必须把一次性 Token 交还调用方，
		// 否则该凭据会永久不可知；HTTP 仍返回 500 并明确标注需 Reconcile，绝不伪报成功。
		resp["ok"] = false
		resp["error"] = "audit completion failed; credential committed, reconcile required"
		resp["op_id"] = opID
		resp["status"] = after
		writeJSON(w, http.StatusInternalServerError, resp)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// bufferedBody 读取并限制请求体（兼容 gzip），同时恢复 r.Body 供后续解码。
func bufferedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	defer r.Body.Close()
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	var body io.Reader = r.Body
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			return nil, fmt.Errorf("invalid gzip body: %w", err)
		}
		defer zr.Close()
		body = io.LimitReader(zr, limit+1)
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("body too large")
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	r.Header.Del("Content-Encoding")
	return data, nil
}

// decodeBody 读取请求体（支持 gzip），限制压缩前/后大小。
func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, out any) error {
	data, err := bufferedBody(w, r, limit)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func handleHeartbeat(astore *AnomalyStore, w http.ResponseWriter, r *http.Request) {
	var hb model.Heartbeat
	if err := decodeBody(w, r, 1<<20, &hb); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	if err := astore.ApplyHeartbeat(&hb); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "agent_id": hb.AgentID})
}

func handleAgentHealthBeacon(astore *AnomalyStore, w http.ResponseWriter, r *http.Request) {
	var b model.AgentHealthBeacon
	if err := decodeBody(w, r, 64<<10, &b); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	if err := astore.ApplyAgentHealthBeacon(&b); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "agent_id": b.AgentID})
}

func handleAnomaly(astore *AnomalyStore, w http.ResponseWriter, r *http.Request) {
	var rep model.AnomalyReport
	if err := decodeBody(w, r, 8<<20, &rep); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	accepted, err := astore.ApplyAnomalies(&rep)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "agent_id": rep.AgentID, "accepted": accepted})
}

func handleIncident(astore *AnomalyStore, w http.ResponseWriter, r *http.Request) {
	var rep model.IncidentReport
	if err := decodeBody(w, r, 8<<20, &rep); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	if rep.AgentID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "缺少 agent_id"})
		return
	}
	accepted, err := astore.ApplyIncidents(&rep)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ack": "durable", "agent_id": rep.AgentID, "accepted": accepted})
}

func handleReport(store *Store, w http.ResponseWriter, r *http.Request) {
	var rep model.AgentReport
	if err := decodeBody(w, r, 32<<20, &rep); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	idx, err := store.SaveReport(&rep)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"agent_id":  rep.AgentID,
		"report_id": rep.ReportID,
		"score":     idx.Score,
		"summary":   idx.Summary,
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			log.Printf("%s %s -> %d (%s)", r.Method, r.URL.Path, sw.status, time.Since(start).Round(time.Millisecond))
		}
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// validateProductionCredentialSources 禁止 production 通过命令行参数/环境变量直接传递明文 Token；必须使用受控凭据文件。
func validateProductionCredentialSources(opt Options) error {
	if opt.Mode != "production" {
		return nil
	}
	if strings.TrimSpace(opt.Token) != "" || strings.TrimSpace(opt.AdminToken) != "" || strings.TrimSpace(opt.SuperAdminToken) != "" {
		return errors.New("production 禁止通过 --token/--admin-token/--superadmin-token 或对应环境变量传递明文凭据，请使用权限受控的凭据文件")
	}
	if opt.AgentCredentialFile != "" && opt.TokenFile != "" {
		return errors.New("production 请在 --agent-credentials 与 --token-file 中仅选择一种 Agent 凭据源")
	}
	return nil
}

// validateTransportOptions 校验运行模式、TLS/mTLS 与明文 HTTP 监听限制，并构建 TLS 配置。
func validateTransportOptions(opt *Options) (*tls.Config, bool, error) {
	if opt.Mode != "production" && opt.Mode != "development" {
		return nil, false, fmt.Errorf("未知运行模式 %q（仅支持 production / development）", opt.Mode)
	}
	production := opt.Mode == "production"
	if opt.AllowInsecureHTTP {
		if production {
			return nil, false, errors.New("production 模式禁止 --allow-insecure-http，不允许自动降级为明文 HTTP")
		}
		if !isLoopbackListen(opt.Listen) {
			return nil, false, fmt.Errorf("--allow-insecure-http 仅允许绑定 127.0.0.1 或 ::1，拒绝绑定 %s", opt.Listen)
		}
		warnSecurity("明文 HTTP 仅允许本机 loopback 开发测试，管理员与 Agent Token 存在被窃取风险")
	}
	useTLS := opt.TLSCert != "" || opt.TLSKey != "" || opt.ClientCA != "" || opt.ClientCRL != ""
	if production {
		if !useTLS || opt.ClientCA == "" || opt.ClientCRL == "" {
			return nil, false, errors.New("production 模式强制 HTTPS + mTLS + 客户端证书吊销校验：必须配置 --tls-cert、--tls-key、--client-ca 与 --client-crl，不允许降级")
		}
	} else if !useTLS && !opt.AllowInsecureHTTP {
		return nil, false, errors.New("未配置 TLS 且未显式允许 --allow-insecure-http（仅 loopback）")
	}
	if !useTLS {
		return nil, false, nil
	}
	if opt.TLSCert == "" || opt.TLSKey == "" {
		return nil, false, errors.New("TLS 配置错误: --client-ca/HTTPS 需要同时配置 --tls-cert 与 --tls-key")
	}
	cfg, err := buildServerTLSConfigWithCRL(opt.TLSCert, opt.TLSKey, opt.ClientCA, opt.ClientCRL)
	if err != nil {
		return nil, false, fmt.Errorf("TLS 配置错误: %w", err)
	}
	return cfg, true, nil
}

func reconcileStartupAudit(audit *AuditLog, astore *AnomalyStore, creds *CredentialStore) (int, error) {
	return audit.Reconcile(func(op AuditEvent) (string, string, error) {
		switch {
		case op.Action == "incident.close":
			if astore == nil {
				return "", "unknown", errors.New("入侵节点存储不可用")
			}
			n, ok := astore.GetIncident(op.Target, op.IncidentID)
			if !ok {
				return "", "unknown", errors.New("审计 intent 对应的入侵节点不存在或业务文件不可读")
			}
			closeOpID := astore.CloseOperationID(op.Target, op.IncidentID)
			if closeOpID == op.OpID && op.OpID != "" {
				return n.State, "consistent", nil
			}
			if closeOpID != "" && closeOpID != op.OpID {
				return n.State, "mismatch", fmt.Errorf("节点记录了不同的关闭操作 ID")
			}
			if op.Before != "" && n.State == op.Before {
				return n.State, "not_applied", nil
			}
			if n.State == model.StateClosed {
				return n.State, "unknown", errors.New("节点已关闭但缺少与该 intent 匹配的持久化操作标记")
			}
			return n.State, "mismatch", nil
		case strings.HasPrefix(op.Action, "credential."):
			after, status := reconcileCredentialState(creds, op)
			if status == "unknown" {
				return after, status, errors.New("凭据库未从既有权威文件加载或不可用")
			}
			return after, status, nil
		default:
			return "", "unknown", fmt.Errorf("未知关键操作类型 %q", op.Action)
		}
	})
}

func reconcileCredentialState(creds *CredentialStore, op AuditEvent) (string, string) {
	if creds == nil || !creds.LoadedFromDisk() || op.OpID == "" {
		return "", "unknown"
	}
	if !creds.OperationCommitted(op.Target, op.OpID) {
		if op.Before != "" && creds.Fingerprint(op.Target) == op.Before {
			return "unchanged", "not_applied"
		}
		return "", "mismatch"
	}

	var active, revoked, disabled int
	for _, c := range creds.List() {
		if c.AgentID != op.Target {
			continue
		}
		switch {
		case !c.RevokedAt.IsZero():
			revoked++
		case !c.Enabled:
			disabled++
		default:
			active++
		}
	}
	switch op.Action {
	case "credential.revoke":
		if revoked > 0 && active == 0 {
			return "revoked", "consistent"
		}
	case "credential.disable":
		if disabled+revoked > 0 && active == 0 {
			return "disabled", "consistent"
		}
	case "credential.enable":
		if active > 0 {
			return "enabled", "consistent"
		}
	case "credential.register", "credential.rotate":
		if active > 0 {
			return "credential_active", "consistent"
		}
	}
	return "", "mismatch"
}

func securityTransportName(useTLS, mtls, insecureHTTP bool) string {
	switch {
	case mtls:
		return "HTTPS+mTLS"
	case useTLS:
		return "HTTPS(无客户端证书校验)"
	case insecureHTTP:
		return "HTTP(仅loopback开发)"
	default:
		return "none"
	}
}

func displayAddr(listen string) string {
	if strings.HasPrefix(listen, ":") {
		return "127.0.0.1" + listen
	}
	return listen
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
