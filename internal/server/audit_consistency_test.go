package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func newAuditedTestServer(t *testing.T, audit *AuditLog, seed []string) (*httptest.Server, *AnomalyStore, *CredentialStore) {
	t.Helper()
	dir := t.TempDir()
	store, _ := NewStore(dir, 5, 10*time.Minute)
	astore, _ := NewAnomalyStore(dir, 10*time.Minute)
	creds, err := NewCredentialStore("", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	am, err := NewAuthManager(creds, []string{
		"viewer:admin:" + testAdminToken,
		testSuperAdminName + ":superadmin:" + testSuperAdminTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewHandlerWithAuth(store, astore, am, audit))
	t.Cleanup(srv.Close)
	t.Cleanup(astore.Close)
	return srv, astore, creds
}

const webAgentToken = "web-agent-secret-token-0123456789"

func seedIncidentForTest(t *testing.T, srv *httptest.Server, tok, agentID, id string) {
	t.Helper()
	rep := model.IncidentReport{
		AgentID: agentID, SentAt: time.Now(),
		Nodes: []model.IntrusionNode{sampleIncident(id, model.StateOpen, time.Now())},
	}
	resp := postJSON(t, srv.URL+"/api/v1/agent/incident", tok, rep)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("建立测试入侵节点失败: %d", resp.StatusCode)
	}
}

// P1-8：审计不可写时，事件关闭与凭据注册/撤销均不得执行业务状态变更。
func TestAuditUnwritableBlocksCriticalOperations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	hooks := defaultPersistHooks()
	hooks.Append = func(path string, data []byte) error { return errors.New("inject audit disk full") }
	audit, err := NewAuditLogWithHooks(path, hooks)
	if err != nil {
		t.Fatal(err)
	}
	srv, astore, creds := newAuditedTestServer(t, audit, []string{
		"agent-a:agent-a-secret-token-0123456789",
		"web-01:" + webAgentToken,
	})
	seedIncidentForTest(t, srv, webAgentToken, "web-01", "inc-blocked")

	// 事件关闭必须失败且状态不变。
	resp := doReq(t, http.MethodPost, srv.URL+"/api/v1/incidents/inc-blocked/close?agent=web-01",
		bearer(testSuperAdminTok), map[string]string{"reason": "test"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("审计不可写时关闭必须 500，实际 %d", resp.StatusCode)
	}
	if n, ok := astore.GetIncident("web-01", "inc-blocked"); !ok || n.State != model.StateOpen {
		t.Fatalf("审计失败后事件不得被关闭: ok=%v state=%s", ok, n.State)
	}

	// 撤销 Token 必须失败且 Token 仍有效。
	resp = doReq(t, http.MethodPost, srv.URL+"/api/v1/admin/credentials/revoke",
		bearer(testSuperAdminTok), map[string]string{"agent_id": "agent-a"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("审计不可写时撤销必须 500，实际 %d", resp.StatusCode)
	}
	if _, res := creds.Authenticate("agent-a-secret-token-0123456789", "agent-a", time.Now()); res != AuthOK {
		t.Fatalf("撤销失败后 Token 必须仍有效，实际 %s", res)
	}

	// 注册 Token 必须失败且凭据数不变。
	before := creds.Count()
	resp = doReq(t, http.MethodPost, srv.URL+"/api/v1/admin/credentials/register",
		bearer(testSuperAdminTok), map[string]string{"agent_id": "agent-b"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("审计不可写时注册必须 500，实际 %d", resp.StatusCode)
	}
	if creds.Count() != before {
		t.Fatalf("注册失败后凭据数不得变化: %d -> %d", before, creds.Count())
	}
}

// P1-8：模拟进程在业务提交后、审计 complete 前中断；重启后通过 Reconcile 恢复核对。
func TestAuditCompleteFailureAndReconcile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	var calls int32
	hooks := defaultPersistHooks()
	hooks.Append = func(p string, data []byte) error {
		if atomic.AddInt32(&calls, 1) > 1 {
			return errors.New("inject complete failure")
		}
		return appendAuditLine(p, data)
	}
	audit, err := NewAuditLogWithHooks(path, hooks)
	if err != nil {
		t.Fatal(err)
	}
	srv, astore, _ := newAuditedTestServer(t, audit, []string{
		"agent-a:agent-a-secret-token-0123456789",
		"web-01:" + webAgentToken,
	})
	seedIncidentForTest(t, srv, webAgentToken, "web-01", "inc-crash")

	resp := doReq(t, http.MethodPost, srv.URL+"/api/v1/incidents/inc-crash/close?agent=web-01",
		bearer(testSuperAdminTok), map[string]string{"reason": "crash test"})
	var body map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(body["error"], "reconcile required") {
		t.Fatalf("complete 失败必须明确提示需核对: %d %v", resp.StatusCode, body)
	}
	if n, ok := astore.GetIncident("web-01", "inc-crash"); !ok || n.State != model.StateClosed {
		t.Fatalf("业务已提交，事件应为 closed")
	}

	// 模拟重启：重新加载审计链并核对未完成的 intent。
	reloaded, err := NewAuditLog(path)
	if err != nil {
		t.Fatalf("重启后 intent 审计链应有效: %v", err)
	}
	pending, err := reloaded.PendingIntents()
	if err != nil || len(pending) != 1 || pending[0].IncidentID != "inc-crash" {
		t.Fatalf("应识别出 1 条未完成 intent: %d %v", len(pending), err)
	}
	recovered, err := reloaded.Reconcile(func(op AuditEvent) (after, status string, err error) {
		n, ok := astore.GetIncident(op.Target, op.IncidentID)
		if !ok {
			return "", "unknown", nil
		}
		return n.State, "consistent", nil
	})
	if err != nil || recovered != 1 {
		t.Fatalf("恢复核对应补写 1 条记录: %d %v", recovered, err)
	}
	pending, _ = reloaded.PendingIntents()
	if len(pending) != 0 {
		t.Fatalf("恢复后不应有未完成 intent: %d", len(pending))
	}
	evs, err := reloaded.ListWithError(10, "", "")
	if err != nil || len(evs) < 2 {
		t.Fatalf("审计链应完整: %d %v", len(evs), err)
	}
}

func TestCredentialAuditCompleteFailureReturnsCommittedTokenForRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var calls int32
	hooks := defaultPersistHooks()
	hooks.Append = func(p string, data []byte) error {
		if atomic.AddInt32(&calls, 1) > 1 {
			return errors.New("inject credential complete failure")
		}
		return appendAuditLine(p, data)
	}
	audit, err := NewAuditLogWithHooks(path, hooks)
	if err != nil {
		t.Fatal(err)
	}
	srv, _, creds := newAuditedTestServer(t, audit, []string{"agent-a:agent-a-secret-token-0123456789"})
	resp := doReq(t, http.MethodPost, srv.URL+"/api/v1/admin/credentials/rotate",
		bearer(testSuperAdminTok), map[string]string{"agent_id": "agent-a"})
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError || body["ok"] != false || body["op_id"] == nil {
		t.Fatalf("审计 complete 失败必须返回 500 与恢复标识: status=%d body=%v", resp.StatusCode, body)
	}
	tok, _ := body["token"].(string)
	if len(tok) < 16 {
		t.Fatalf("已提交注册/轮换的单次 Token 必须交还调用方，避免凭据不可知: %v", body)
	}
	if _, res := creds.Authenticate(tok, "agent-a", time.Now()); res != AuthOK {
		t.Fatalf("返回 Token 必须对应已提交凭据: %s", res)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), tok) {
		t.Fatal("审计不得包含返回给调用方的明文 Token")
	}
	reloaded, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := reloaded.Reconcile(func(op AuditEvent) (string, string, error) {
		after, status := reconcileCredentialState(creds, op)
		return after, status, nil
	})
	if err != nil || recovered != 1 {
		t.Fatalf("重启恢复核对应识别已提交凭据: recovered=%d err=%v", recovered, err)
	}
}

// P2-10：审计哈希链检测历史篡改、截断、重复序号，且损坏日志不被当成空日志。
func TestAuditHashChainTamperDetection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"incident.close", "credential.revoke", "credential.register"} {
		if _, err := audit.Append(AuditEvent{Actor: "root-admin", Action: action, Target: "web-01", Result: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewAuditLog(path); err != nil {
		t.Fatalf("完好审计链应通过启动校验: %v", err)
	}
	original, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSuffix(string(original), "\n"), "\n")

	cases := []struct {
		name   string
		mutate func([]string) []string
	}{
		{"modify_content", func(l []string) []string {
			var ev AuditEvent
			_ = json.Unmarshal([]byte(l[1]), &ev)
			ev.Reason = "tampered"
			b, _ := json.Marshal(ev)
			l[1] = string(b)
			return l
		}},
		{"truncate_tail", func(l []string) []string { return l[:len(l)-1] }},
		{"duplicate_seq", func(l []string) []string {
			var ev AuditEvent
			_ = json.Unmarshal([]byte(l[2]), &ev)
			ev.Seq = 1
			b, _ := json.Marshal(ev)
			l[2] = string(b)
			return l
		}},
		{"corrupt_line", func(l []string) []string { l[0] = "{not-json"; return l }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := append([]string(nil), lines...)
			cp = tc.mutate(cp)
			_ = os.WriteFile(path, []byte(strings.Join(cp, "\n")+"\n"), 0o600)
			if _, err := NewAuditLog(path); err == nil {
				t.Fatal("损坏的审计链必须被识别，不能当空日志")
			}
			broken := &AuditLog{path: path, lastHash: auditGenesisHash}
			broken.broken = errors.New("chain broken")
			if _, err := broken.ListWithError(10, "", ""); err == nil {
				t.Fatal("审计读取失败必须返回明确错误")
			}
		})
	}
}

// P1-8 / P2-10：审计记录不包含明文 Token。
func TestAuditCompleteFindsIntentBeyondAPILimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	opID, err := audit.Begin(AuditEvent{Actor: "root-admin", Action: "incident.close", Target: "web-01", IncidentID: "old-intent"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 510; i++ {
		if _, err := audit.Append(AuditEvent{Actor: "root-admin", Action: "noise", Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := audit.Complete(opID, "closed", "success", ""); err != nil {
		t.Fatalf("Complete 不得受管理 API 分页上限影响: %v", err)
	}
	pending, err := audit.PendingIntents()
	if err != nil || len(pending) != 0 {
		t.Fatalf("完成后的 intent 不得残留: pending=%d err=%v", len(pending), err)
	}
}

func TestAuditNeverContainsPlaintextToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	srv, _, creds := newAuditedTestServer(t, audit, []string{"agent-a:agent-a-secret-token-0123456789"})
	resp := doReq(t, http.MethodPost, srv.URL+"/api/v1/admin/credentials/rotate",
		bearer(testSuperAdminTok), map[string]string{"agent_id": "agent-a"})
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	newTok, _ := body["token"].(string)
	if resp.StatusCode != http.StatusOK || len(newTok) < 16 {
		t.Fatalf("轮换应返回新 Token: %d %v", resp.StatusCode, body)
	}
	if _, res := creds.Authenticate(newTok, "agent-a", time.Now()); res != AuthOK {
		t.Fatalf("新 Token 应可用: %s", res)
	}
	data, _ := os.ReadFile(path)
	for _, tok := range []string{newTok, "agent-a-secret-token-0123456789"} {
		if strings.Contains(string(data), tok) {
			t.Fatal("审计日志不得包含明文 Token")
		}
	}
	evs, err := audit.ListWithError(10, "", "")
	if err != nil || len(evs) == 0 {
		t.Fatalf("审计记录应可读取: %d %v", len(evs), err)
	}
}
