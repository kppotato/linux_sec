package server

import (
	"bytes"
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
	creds, err := NewCredentialStore(filepath.Join(dir, "agent-credentials.json"), seed, false)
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
	t.Cleanup(func() { _ = astore.Close() })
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
	srv, astore, creds := newAuditedTestServer(t, audit, []string{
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

	// 模拟重启：从业务文件、权威凭据库与审计文件重新加载后进行恢复核对。
	reloaded, err := NewAuditLog(path)
	if err != nil {
		t.Fatalf("重启后 intent 审计链应有效: %v", err)
	}
	reloadedStore, err := NewAnomalyStore(astore.dir, 10*time.Minute)
	if err != nil {
		t.Fatalf("重载入侵节点失败: %v", err)
	}
	defer reloadedStore.Close()
	reloadedCreds, err := NewCredentialStore(creds.path, nil, false)
	if err != nil {
		t.Fatalf("重载权威凭据库失败: %v", err)
	}
	pending, err := reloaded.PendingIntents()
	if err != nil || len(pending) != 1 || pending[0].IncidentID != "inc-crash" {
		t.Fatalf("应识别出 1 条未完成 intent: %d %v", len(pending), err)
	}
	resolved, err := reconcileStartupAudit(reloaded, reloadedStore, reloadedCreds)
	if err != nil || resolved != 1 {
		t.Fatalf("重启后应依据持久化操作标记确认已提交关闭: %d %v", resolved, err)
	}
	pending, _ = reloaded.PendingIntents()
	if len(pending) != 0 {
		t.Fatalf("已验证完成后不应有未完成 intent: %d", len(pending))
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
	reloadedCreds, err := NewCredentialStore(creds.path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	reloadedStore, err := NewAnomalyStore(filepath.Dir(creds.path), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer reloadedStore.Close()
	resolved, err := reconcileStartupAudit(reloaded, reloadedStore, reloadedCreds)
	if err != nil || resolved != 1 {
		t.Fatalf("重启恢复核对应识别已提交凭据: resolved=%d err=%v", resolved, err)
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

func newPendingIncidentClose(t *testing.T, dataDir string, currentState string) (*AuditLog, *AnomalyStore, string) {
	t.Helper()
	astore, err := NewAnomalyStore(dataDir, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	node := sampleIncident("incident-pending", currentState, time.Now())
	node.AgentID = "agent-pending"
	report := model.IncidentReport{AgentID: "agent-pending", SentAt: time.Now(), Nodes: []model.IntrusionNode{node}}
	if _, err := astore.ApplyIncidents(&report); err != nil {
		t.Fatal(err)
	}
	audit, err := NewAuditLog(filepath.Join(dataDir, "security-audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	opID, err := audit.Begin(AuditEvent{
		Actor: "root-admin", Role: RoleSuperAdmin, Action: "incident.close", Target: "agent-pending",
		IncidentID: "incident-pending", Before: model.StateOpen, Timestamp: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return audit, astore, opID
}

func TestReconcileNotAppliedIsTerminalButNotSuccessful(t *testing.T) {
	dataDir := t.TempDir()
	audit, astore, _ := newPendingIncidentClose(t, dataDir, model.StateOpen)
	defer astore.Close()
	resolved, err := reconcileStartupAudit(audit, astore, nil)
	if err != nil || resolved != 1 {
		t.Fatalf("Before 状态未变化时应记录已证明未执行: resolved=%d err=%v", resolved, err)
	}
	pending, err := audit.PendingIntents()
	if err != nil || len(pending) != 0 {
		t.Fatalf("明确 not_applied 后应结清待核实项: pending=%d err=%v", len(pending), err)
	}
	events, err := audit.ListWithError(10, "", "")
	if err != nil || len(events) < 2 {
		t.Fatalf("应保留 intent 与结果记录: events=%d err=%v", len(events), err)
	}
	foundNotApplied := false
	for _, ev := range events {
		if ev.OpID != "" && ev.Phase == auditPhaseResolved && ev.Result == "not_applied" {
			foundNotApplied = true
		}
	}
	if !foundNotApplied {
		t.Fatal("未执行的操作不得记录为成功恢复")
	}
}

func TestReconcileMismatchAndUnknownRemainPending(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state string
		want  string
	}{
		{name: "intermediate_business_state", state: model.StateOngoing, want: "mismatch"},
		{name: "missing_business_data_file", state: model.StateOpen, want: "unknown"},
		{name: "partially_written_business_data", state: model.StateOpen, want: "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			audit, initialStore, _ := newPendingIncidentClose(t, dataDir, tc.state)
			initialStore.Close() // 模拟进程退出，确保业务快照已同步。
			incidentPath := filepath.Join(dataDir, "incidents", safeName("agent-pending")+".json")
			switch tc.name {
			case "missing_business_data_file":
				if err := os.Remove(incidentPath); err != nil {
					t.Fatal(err)
				}
			case "partially_written_business_data":
				if err := os.WriteFile(incidentPath, []byte(`{"agent_id":"agent-pending","nodes":[`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "partially_written_business_data" {
				corruptBefore, err := os.ReadFile(incidentPath)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := NewAnomalyStore(dataDir, 10*time.Minute); err == nil {
					t.Fatal("部分写入的业务 JSON 必须在加载阶段拒绝创建 Store")
				} else if !strings.Contains(err.Error(), incidentPath) || !strings.Contains(err.Error(), "agent-pending") {
					t.Fatalf("加载错误应包含损坏文件路径和 Agent: %v", err)
				}
				corruptAfter, err := os.ReadFile(incidentPath)
				if err != nil || !bytes.Equal(corruptAfter, corruptBefore) {
					t.Fatalf("损坏业务文件必须保持原样: err=%v", err)
				}
				pending, pendingErr := audit.PendingIntents()
				if pendingErr != nil || len(pending) != 1 {
					t.Fatalf("损坏业务文件不得清除审计 intent: pending=%d err=%v", len(pending), pendingErr)
				}
				if _, auditErr := audit.ListWithError(10, "", ""); auditErr != nil {
					t.Fatalf("业务文件损坏处理后审计链应保持有效: %v", auditErr)
				}
				return
			}
			astore, err := NewAnomalyStore(dataDir, 10*time.Minute)
			if tc.name == "missing_business_data_file" {
				if err == nil {
					_ = astore.Close()
					t.Fatal("提交记录指向的入侵快照缺失时必须 fail-closed")
				}
				pending, pendingErr := audit.PendingIntents()
				if pendingErr != nil || len(pending) != 1 {
					t.Fatalf("快照缺失不得清除审计 intent: pending=%d err=%v", len(pending), pendingErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer astore.Close()
			resolved, err := reconcileStartupAudit(audit, astore, nil)
			if !errors.Is(err, ErrAuditReconcileUnresolved) {
				t.Fatalf("%s 状态必须拒绝启动核对成功: resolved=%d err=%v", tc.want, resolved, err)
			}
			pending, pendingErr := audit.PendingIntents()
			if pendingErr != nil || len(pending) != 1 {
				t.Fatalf("未确定结果必须保持 pending: pending=%d err=%v", len(pending), pendingErr)
			}
		})
	}
}

func TestLegacyRecoveredMismatchDoesNotClearPending(t *testing.T) {
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	opID, err := audit.Begin(AuditEvent{Action: "incident.close", Target: "agent-a", IncidentID: "inc-a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Append(AuditEvent{OpID: opID, Phase: auditPhaseRecov, Result: "mismatch"}); err != nil {
		t.Fatal(err)
	}
	pending, err := audit.PendingIntents()
	if err != nil || len(pending) != 1 {
		t.Fatalf("旧版 mismatch recovered 不能清除 intent: pending=%d err=%v", len(pending), err)
	}
}

func TestExecuteRejectsMismatchAndUnknownDuringStartupReconcile(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state string
		lose  bool
	}{
		{name: "mismatch", state: model.StateOngoing},
		{name: "unknown", state: model.StateOpen, lose: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			_, astore, _ := newPendingIncidentClose(t, dataDir, tc.state)
			astore.Close()
			if tc.lose {
				incidentPath := filepath.Join(dataDir, "incidents", safeName("agent-pending")+".json")
				if err := os.Remove(incidentPath); err != nil {
					t.Fatal(err)
				}
			}
			code := Execute([]string{
				"--mode", "development", "--listen", "127.0.0.1:0", "--allow-insecure-http", "--data", dataDir,
				"--token", "agent-startup-token-0123456789", "--superadmin-token", "super-startup-token-0123456789",
			})
			if code != 1 {
				t.Fatalf("Reconcile %s 时服务必须在监听前拒绝启动，退出码=%d", tc.name, code)
			}
		})
	}
}

func TestCredentialReconcileStateMismatchRemainsPending(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent-credentials.json")
	creds, err := NewCredentialStore(path, []string{"agent-a:seed-agent-token-0123456789"}, false)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := NewAuditLog(filepath.Join(dir, "security-audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	before := creds.Fingerprint("agent-a")
	opID, err := audit.Begin(AuditEvent{Actor: "root-admin", Action: "credential.rotate", Target: "agent-a", Before: before})
	if err != nil {
		t.Fatal(err)
	}
	// 模拟另一个未关联该 intent 的状态写入：快照变化，但没有 operation ID 证明是本次操作。
	if _, err := creds.Register("agent-a", "unrelated-agent-token-0123456789", time.Now(), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewCredentialStore(path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if after, status := reconcileCredentialState(reloaded, AuditEvent{
		OpID: opID, Action: "credential.rotate", Target: "agent-a", Before: before,
	}); status != "mismatch" || after != "" {
		t.Fatalf("未关联 operation ID 的凭据状态变化必须为 mismatch: after=%q status=%s", after, status)
	}
	resolved, err := reconcileStartupAudit(audit, nil, reloaded)
	if !errors.Is(err, ErrAuditReconcileUnresolved) || resolved != 0 {
		t.Fatalf("凭据状态无法关联到 intent 时必须拒绝启动: resolved=%d err=%v", resolved, err)
	}
	pending, err := audit.PendingIntents()
	if err != nil || len(pending) != 1 {
		t.Fatalf("凭据状态 mismatch 必须保持 pending: pending=%d err=%v", len(pending), err)
	}
}

func TestCredentialReconcileMissingOrMismatchedDBStaysPending(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent-credentials.json")
	seed := []string{"agent-a:seed-agent-token-0123456789"}
	creds, err := NewCredentialStore(path, seed, false)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := NewAuditLog(filepath.Join(dir, "security-audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	opID, err := audit.Begin(AuditEvent{Actor: "root-admin", Action: "credential.rotate", Target: "agent-a", Before: creds.Fingerprint("agent-a")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := creds.RegisterWithOperationID("agent-a", "replacement-agent-token-0123456789", time.Now(), 5*time.Minute, opID); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// 缺失后从 seed 重建的文件不是权威原快照，不能用于推断 intent 结果。
	rebuilt, err := NewCredentialStore(path, seed, false)
	if err != nil {
		t.Fatal(err)
	}
	if rebuilt.LoadedFromDisk() {
		t.Fatal("缺失数据库由 seed 重建，不得误标为从权威磁盘加载")
	}
	_, status := reconcileCredentialState(rebuilt, AuditEvent{OpID: opID, Action: "credential.rotate", Target: "agent-a", Before: creds.Fingerprint("agent-a")})
	if status != "unknown" {
		t.Fatalf("凭据库缺失/重建时应为 unknown，实际 %s", status)
	}
	resolved, err := reconcileStartupAudit(audit, nil, rebuilt)
	if !errors.Is(err, ErrAuditReconcileUnresolved) || resolved != 0 {
		t.Fatalf("凭据库与审计状态不一致必须拒绝启动: resolved=%d err=%v", resolved, err)
	}
	pending, err := audit.PendingIntents()
	if err != nil || len(pending) != 1 {
		t.Fatalf("未能核实的凭据 intent 必须保持 pending: %d %v", len(pending), err)
	}
}
