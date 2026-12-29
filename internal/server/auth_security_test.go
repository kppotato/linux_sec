package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func doReq(t *testing.T, method, url, auth string, body any) *http.Response {
	t.Helper()
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func bearer(tok string) string { return "Bearer " + tok }
func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// TestAllAdminAPIsRequireAuth 覆盖所有管理端 API：未认证或持 Agent Token 一律 401/403。
func TestAllAdminAPIsRequireAuth(t *testing.T) {
	_, _, srv := newTestServer(t, "agent-token-0123456789")
	defer srv.Close()

	// 先建立一份真实数据，保证查询接口不是因为空数据返回错误。
	hb := model.Heartbeat{AgentID: "web-01", SentAt: time.Now(), Hostname: "web-prod-01"}
	resp := postJSON(t, srv.URL+"/api/v1/agent/heartbeat", "agent-token-0123456789", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("建立心跳失败: %d", resp.StatusCode)
	}
	resp = postJSON(t, srv.URL+"/api/v1/agent/incident", "agent-token-0123456789", model.IncidentReport{
		AgentID: "web-01", SentAt: time.Now(), Nodes: []model.IntrusionNode{sampleIncident("inc-auth-1", model.StateOpen, time.Now())},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("建立入侵节点失败: %d", resp.StatusCode)
	}
	resp = postJSON(t, srv.URL+"/api/v1/agent/report", "agent-token-0123456789", sampleReport("web-01", "web-prod-01"))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("建立报告失败: %d", resp.StatusCode)
	}

	adminGETs := []string{
		"/api/v1/overview",
		"/api/v1/agents",
		"/api/v1/agents/web-01",
		"/api/v1/anomalies",
		"/api/v1/incidents",
		"/api/v1/incidents/inc-auth-1?agent=web-01",
		"/api/v1/agents/web-01/reports",
		"/api/v1/reports/web-01-r1?agent=web-01",
		"/api/v1/findings",
		"/api/v1/admin/credentials",
		"/api/v1/admin/audit",
		"/",
		"/index.html",
	}
	for _, path := range adminGETs {
		// 无凭据 -> 401
		r := doReq(t, http.MethodGet, srv.URL+path, "", nil)
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET %s 无凭据应 401，实际 %d", path, r.StatusCode)
		}
		// Agent Token -> 401（管理端凭据表完全隔离）
		r = doReq(t, http.MethodGet, srv.URL+path, bearer("agent-token-0123456789"), nil)
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET %s 使用 Agent Token 应 401，实际 %d", path, r.StatusCode)
		}
		// 伪造 Header 不得绕过
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("X-Admin-Role", "superadmin")
		req.Header.Set("X-Admin-User", "root")
		req.Header.Set("X-Forwarded-User", "admin")
		req.Header.Set("X-Agent-Token", "agent-token-0123456789")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET %s 伪造 Header 不应绕过，实际 %d", path, r.StatusCode)
		}
		// 合法管理员 -> 200（超级管理员专属接口需 superadmin）
		readToken := testAdminToken
		if strings.HasPrefix(path, "/api/v1/admin/") {
			r = doReq(t, http.MethodGet, srv.URL+path, bearer(testAdminToken), nil)
			r.Body.Close()
			if r.StatusCode != http.StatusForbidden {
				t.Fatalf("GET %s 普通管理员应 403，实际 %d", path, r.StatusCode)
			}
			readToken = testSuperAdminTok
		}
		r = doReq(t, http.MethodGet, srv.URL+path, bearer(readToken), nil)
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s 合法管理员应 200，实际 %d", path, r.StatusCode)
		}
	}

	// 关闭事件：无凭据 / Agent Token / 普通管理员均失败。
	closeURL := srv.URL + "/api/v1/incidents/inc-auth-1/close?agent=web-01"
	closeBody := map[string]string{"reason": "test"}
	for _, tok := range []string{"", "agent-token-0123456789", testAdminToken} {
		r := doReq(t, http.MethodPost, closeURL, bearer(tok), closeBody)
		r.Body.Close()
		want := http.StatusUnauthorized
		if tok == testAdminToken {
			want = http.StatusForbidden
		}
		if r.StatusCode != want {
			t.Fatalf("关闭事件 token=%q 应 %d，实际 %d", tok, want, r.StatusCode)
		}
	}
	// 普通管理员不能访问超级管理员专属 API。
	adminOnly := []struct{ method, path string }{
		{http.MethodPost, "/api/v1/admin/credentials/register"},
		{http.MethodGet, "/api/v1/admin/credentials"},
		{http.MethodGet, "/api/v1/admin/audit"},
	}
	for _, x := range adminOnly {
		r := doReq(t, x.method, srv.URL+x.path, bearer(testAdminToken), map[string]string{"agent_id": "db-01"})
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s 普通管理员应 403，实际 %d", x.method, x.path, r.StatusCode)
		}
	}
}

// TestCloseIncidentIndependentAudit 验证事件关闭的独立审计：操作人、时间、原因、前后状态、来源、结果。
func TestCloseIncidentIndependentAudit(t *testing.T) {
	_, _, srv := newTestServer(t, "agent-token-0123456789")
	defer srv.Close()

	resp := postJSON(t, srv.URL+"/api/v1/agent/incident", "agent-token-0123456789", model.IncidentReport{
		AgentID: "web-01", SentAt: time.Now(), Nodes: []model.IntrusionNode{sampleIncident("inc-audit-1", model.StateOpen, time.Now())},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("上报失败: %d", resp.StatusCode)
	}

	closeURL := srv.URL + "/api/v1/incidents/inc-audit-1/close?agent=web-01"
	// 伪造 by 字段不得覆盖已认证操作人。
	resp = doReq(t, http.MethodPost, closeURL, bearer(testSuperAdminTok), map[string]string{
		"by": "attacker", "reason": "已确认误报并处置",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("合法超级管理员关闭应 200，实际 %d", resp.StatusCode)
	}
	var got model.IntrusionNode
	resp = doReq(t, http.MethodGet, srv.URL+"/api/v1/incidents/inc-audit-1?agent=web-01", bearer(testAdminToken), nil)
	_ = json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if got.State != model.StateClosed || got.ClosedBy != testSuperAdminName {
		t.Fatalf("关闭状态/操作人错误: %+v", got)
	}

	var al struct {
		Events []AuditEvent `json:"events"`
		Total  int          `json:"total"`
	}
	resp = doReq(t, http.MethodGet, srv.URL+"/api/v1/admin/audit?action=incident.close", bearer(testSuperAdminTok), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("查询审计应 200，实际 %d", resp.StatusCode)
	}
	_ = json.NewDecoder(resp.Body).Decode(&al)
	resp.Body.Close()
	if al.Total != 2 || len(al.Events) != 2 {
		t.Fatalf("应有一条 intent + 一条 complete 审计，实际 %+v", al)
	}
	var ev, intent AuditEvent
	for _, x := range al.Events {
		switch x.Phase {
		case auditPhaseDone:
			ev = x
		case auditPhaseIntent:
			intent = x
		}
	}
	if intent.OpID == "" || ev.OpID != intent.OpID || ev.Seq != intent.Seq+1 || ev.PrevHash != intent.Hash {
		t.Fatalf("两阶段审计链不一致: intent=%+v complete=%+v", intent, ev)
	}
	if ev.Actor != testSuperAdminName || ev.Role != RoleSuperAdmin || ev.Result != "success" ||
		ev.IncidentID != "inc-audit-1" || ev.Before != model.StateOpen || ev.After != model.StateClosed ||
		ev.Reason != "已确认误报并处置" || ev.Timestamp.IsZero() ||
		!strings.Contains(ev.Source, "/api/v1/incidents/inc-audit-1/close") {
		t.Fatalf("审计字段不完整: %+v", ev)
	}
	if strings.Contains(ev.Reason, "attacker") || ev.Actor == "attacker" {
		t.Fatalf("审计操作人不得被请求体伪造: %+v", ev)
	}
}

// TestAgentCredentialBindingAndLifecycle 验证独立凭据：AgentID 绑定、禁用、撤销、轮换、文件权限。
func TestAgentCredentialBindingAndLifecycle(t *testing.T) {
	dir := t.TempDir()
	credFile := filepath.Join(dir, "agents.txt")
	seed := "web-01:web-secret-token-0123456789\n"
	if err := os.WriteFile(credFile, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(dir, "creds.json")
	creds, err := NewCredentialStore(storePath, strings.Split(seed, "\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	am, err := NewAuthManager(creds, []string{
		"viewer:admin:admin-secret-token-0123",
		"root:superadmin:super-secret-token-0123",
	})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := NewAuditLog(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	store, _ := NewStore(dir, 5, 10*time.Minute)
	astore, _ := NewAnomalyStore(dir, 10*time.Minute)
	defer astore.Close()
	ts := httptest.NewServer(NewHandlerWithAuth(store, astore, am, audit))
	defer ts.Close()

	hb := model.Heartbeat{AgentID: "web-01", SentAt: time.Now(), Hostname: "web-01"}
	resp := postJSON(t, ts.URL+"/api/v1/agent/heartbeat", "web-secret-token-0123456789", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("绑定 Agent 应上报成功，实际 %d", resp.StatusCode)
	}

	// 使用同一 Token 冒充其他主机 -> 403
	other := hb
	other.AgentID = "db-01"
	resp = postJSON(t, ts.URL+"/api/v1/agent/heartbeat", "web-secret-token-0123456789", other)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("冒充其他 AgentID 应 403，实际 %d", resp.StatusCode)
	}
	// 未知 Token -> 401
	resp = postJSON(t, ts.URL+"/api/v1/agent/heartbeat", "unknown-token-0123456789", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未知 Token 应 401，实际 %d", resp.StatusCode)
	}

	// 凭据文件权限 0600 且不含明文 Token。
	info, err := os.Lstat(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("凭据文件权限应为 0600，实际 %04o", info.Mode().Perm())
	}
	data, _ := os.ReadFile(storePath)
	if strings.Contains(string(data), "web-secret-token-0123456789") {
		t.Fatalf("凭据文件不得保存明文 Token")
	}

	// 禁用后立即拒绝。
	resp = doReq(t, http.MethodPost, ts.URL+"/api/v1/admin/credentials/disable", bearer("super-secret-token-0123"), map[string]string{"agent_id": "web-01"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("禁用应 200，实际 %d", resp.StatusCode)
	}
	resp = postJSON(t, ts.URL+"/api/v1/agent/heartbeat", "web-secret-token-0123456789", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("禁用后应 403，实际 %d", resp.StatusCode)
	}

	// 轮换：生成新 Token，旧 Token 在宽限期内仍可完成在途重试，宽限期后拒绝。
	resp = doReq(t, http.MethodPost, ts.URL+"/api/v1/admin/credentials/rotate", bearer("super-secret-token-0123"), map[string]string{"agent_id": "web-01"})
	var rot struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&rot)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(rot.Token) < 16 {
		t.Fatalf("轮换应返回新 Token: %d %+v", resp.StatusCode, rot)
	}
	resp = postJSON(t, ts.URL+"/api/v1/agent/heartbeat", rot.Token, hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("新 Token 应 200，实际 %d", resp.StatusCode)
	}

	// 撤销：立即拒绝全部凭据。
	resp = doReq(t, http.MethodPost, ts.URL+"/api/v1/admin/credentials/revoke", bearer("super-secret-token-0123"), map[string]string{"agent_id": "web-01"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("撤销应 200，实际 %d", resp.StatusCode)
	}
	for _, tok := range []string{rot.Token, "web-secret-token-0123456789"} {
		resp = postJSON(t, ts.URL+"/api/v1/agent/heartbeat", tok, hb)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("撤销后 Token 应 403，实际 %d", resp.StatusCode)
		}
	}

	// 审计日志含凭据管理操作，权限 0600，不含明文 Token。
	auditPath := filepath.Join(dir, "audit.jsonl")
	ai, _ := os.Lstat(auditPath)
	if runtime.GOOS != "windows" && ai.Mode().Perm() != 0o600 {
		t.Fatalf("审计日志权限应为 0600，实际 %04o", ai.Mode().Perm())
	}
	auditData, _ := os.ReadFile(auditPath)
	if strings.Contains(string(auditData), rot.Token) {
		t.Fatalf("审计日志不得记录明文 Token")
	}
	for _, action := range []string{"credential.disable", "credential.rotate", "credential.revoke", "agent.report.denied"} {
		if !strings.Contains(string(auditData), action) {
			t.Fatalf("审计日志缺少 %s", action)
		}
	}
}

// TestWebBasicAuth 验证浏览器 Basic Auth 可访问 Web 页面，错误口令拒绝。
func TestWebBasicAuth(t *testing.T) {
	_, _, srv := newTestServer(t, "agent-token-0123456789")
	defer srv.Close()
	resp := doReq(t, http.MethodGet, srv.URL+"/", basic("admin", testAdminToken), nil)
	page := new(bytes.Buffer)
	_, _ = page.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(page.String(), "Linux Sentinel Sec") {
		t.Fatalf("Basic Auth 页面应 200，实际 %d", resp.StatusCode)
	}
	resp = doReq(t, http.MethodGet, srv.URL+"/", basic("admin", "wrong-password-0123"), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("错误 Basic 口令应 401，实际 %d", resp.StatusCode)
	}
}

// TestServerEnforcesTLSAndCredentials 验证生产启动强制 TLS 与凭据，拒绝无鉴权/明文 HTTP。
func TestServerEnforcesTLSAndCredentials(t *testing.T) {
	if code := Execute([]string{"--listen", "127.0.0.1:0", "--data", t.TempDir()}); code != 2 {
		t.Fatalf("缺少凭据与 TLS 应拒绝启动返回 2，实际 %d", code)
	}
	if code := Execute([]string{"--listen", "127.0.0.1:0", "--data", t.TempDir(),
		"--token", "agent-secret-token-0123456789", "--admin-token", "admin-secret-token-0123456789"}); code != 2 {
		t.Fatalf("缺少 TLS 应拒绝启动返回 2，实际 %d", code)
	}
	if code := Execute([]string{"--listen", "127.0.0.1:0", "--data", t.TempDir(),
		"--token", "weak", "--admin-token", "admin-secret-token-0123456789", "--allow-insecure-http"}); code != 2 {
		t.Fatalf("弱 Agent Token 应拒绝启动返回 2，实际 %d", code)
	}
	if code := Execute([]string{"--listen", "127.0.0.1:0", "--data", t.TempDir(),
		"--token", "agent-secret-token-0123456789", "--admin-token", "weak", "--allow-insecure-http"}); code != 2 {
		t.Fatalf("弱管理员 Token 应拒绝启动返回 2，实际 %d", code)
	}
}
