package server

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestAtomicWriteReplacesSymlinkWithoutFollowingTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	link := filepath.Join(dir, "snapshot.json")
	if err := os.WriteFile(target, []byte("original target"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("当前系统/账户不支持创建符号链接: %v", err)
	}
	want := []byte("new snapshot")
	if err := atomicWrite(link, want); err != nil {
		t.Fatalf("原子替换符号链接目录项失败: %v", err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("目标路径仍是符号链接，原子替换没有替换目录项")
	}
	got, err := os.ReadFile(link)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("替换后的快照内容错误: got=%q err=%v", got, err)
	}
	targetData, err := os.ReadFile(target)
	if err != nil || string(targetData) != "original target" {
		t.Fatalf("原子写不得跟随目标路径覆盖链接指向文件: got=%q err=%v", targetData, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("业务快照必须使用 0600 权限，实际 %04o", info.Mode().Perm())
	}
}

func writeIncidentStoreSnapshot(t *testing.T, dir, agentID, incidentID string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	node := sampleIncident(incidentID, model.StateOngoing, time.Now())
	node.AgentID = agentID
	data, err := json.Marshal(struct {
		AgentID string                 `json:"agent_id"`
		Nodes   []*model.IntrusionNode `json:"nodes"`
	}{AgentID: agentID, Nodes: []*model.IntrusionNode{&node}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, safeName(agentID)+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeAnomalyStoreSnapshot(t *testing.T, dir, fileAgentID, internalAgentID string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(anomalyFile{
		AgentID: internalAgentID,
		Records: []*model.AnomalyRecord{{AgentID: internalAgentID, EventID: "event-1", Title: "test evidence"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, safeName(fileAgentID)+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runServerStartWithDataDir(t *testing.T, dataDir string) (int, string) {
	t.Helper()
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	originalStderr := os.Stderr
	os.Stderr = writeEnd
	code := Execute([]string{
		"--mode", "development", "--listen", "127.0.0.1:0", "--allow-insecure-http", "--data", dataDir,
		"--token", "agent-startup-corruption-token-0123456789",
		"--superadmin-token", "super-startup-corruption-token-0123456789",
	})
	_ = writeEnd.Close()
	os.Stderr = originalStderr
	output, readErr := io.ReadAll(readEnd)
	_ = readEnd.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	return code, string(output)
}

func createAuditEvidence(t *testing.T, dataDir string) (string, []byte, []byte) {
	t.Helper()
	path := filepath.Join(dataDir, "security-audit.jsonl")
	audit, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Append(AuditEvent{Actor: "test", Action: "evidence.check", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	logBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stateBytes, err := os.ReadFile(auditStatePath(path))
	if err != nil {
		t.Fatal(err)
	}
	return path, logBytes, stateBytes
}

func assertAuditEvidenceUnchanged(t *testing.T, path string, wantLog, wantState []byte) {
	t.Helper()
	gotLog, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	gotState, err := os.ReadFile(auditStatePath(path))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotLog, wantLog) || !bytes.Equal(gotState, wantState) {
		t.Fatal("业务数据加载失败期间不得改写原始审计链或链尾状态")
	}
	audit, err := NewAuditLog(path)
	if err != nil {
		t.Fatalf("数据损坏处理后原始审计链仍须完整: %v", err)
	}
	events, err := audit.ListWithError(10, "", "")
	if err != nil || len(events) != 1 || events[0].Action != "evidence.check" {
		t.Fatalf("审计记录应原样保留: events=%d err=%v", len(events), err)
	}
}

func TestExecuteRejectsTruncatedIncidentAndPreservesEvidence(t *testing.T) {
	dataDir := t.TempDir()
	incidentDir := filepath.Join(dataDir, "incidents")
	badPath := filepath.Join(incidentDir, "agent-bad.json")
	badBytes := []byte(`{"agent_id":"agent-bad","nodes":[`)
	if err := os.MkdirAll(incidentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPath, badBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	goodPath := writeIncidentStoreSnapshot(t, incidentDir, "agent-good", "incident-good")
	goodBefore, err := os.ReadFile(goodPath)
	if err != nil {
		t.Fatal(err)
	}
	auditPath, auditBefore, stateBefore := createAuditEvidence(t, dataDir)

	code, output := runServerStartWithDataDir(t, dataDir)
	if code != 1 {
		t.Fatalf("截断的入侵节点数据必须阻止服务启动，退出码=%d output=%s", code, output)
	}
	if !strings.Contains(output, badPath) || !strings.Contains(output, "agent-bad") {
		t.Fatalf("启动错误应包含损坏文件路径和 Agent: %s", output)
	}
	badAfter, err := os.ReadFile(badPath)
	if err != nil || !bytes.Equal(badAfter, badBytes) {
		t.Fatalf("损坏的原始入侵节点文件必须保留: err=%v", err)
	}
	goodAfter, err := os.ReadFile(goodPath)
	if err != nil || !bytes.Equal(goodAfter, goodBefore) {
		t.Fatalf("同目录其他 Agent 的证据不得被清空或覆盖: err=%v", err)
	}
	assertAuditEvidenceUnchanged(t, auditPath, auditBefore, stateBefore)

	// 启动失败后仍不能获得可接收上报的 Store，故后续上报无法覆盖坏文件。
	if _, err := NewAnomalyStore(dataDir, time.Minute); err == nil {
		t.Fatal("损坏文件存在时不能创建可接收后续上报的 Store")
	}
	badAfter, err = os.ReadFile(badPath)
	if err != nil || !bytes.Equal(badAfter, badBytes) {
		t.Fatalf("拒绝加载后损坏文件不得被后续初始化覆盖: err=%v", err)
	}

	// 运维恢复文件后，业务数据可重新加载，原始审计链仍保持有效。
	if err := os.WriteFile(badPath, mustIncidentSnapshot(t, "agent-bad", "incident-restored"), 0o600); err != nil {
		t.Fatal(err)
	}
	astore, err := NewAnomalyStore(dataDir, time.Minute)
	if err != nil {
		t.Fatalf("恢复合法快照后应可加载: %v", err)
	}
	astore.Close()
	assertAuditEvidenceUnchanged(t, auditPath, auditBefore, stateBefore)
}

func mustIncidentSnapshot(t *testing.T, agentID, incidentID string) []byte {
	t.Helper()
	node := sampleIncident(incidentID, model.StateOngoing, time.Now())
	node.AgentID = agentID
	data, err := json.Marshal(struct {
		AgentID string                 `json:"agent_id"`
		Nodes   []*model.IntrusionNode `json:"nodes"`
	}{AgentID: agentID, Nodes: []*model.IntrusionNode{&node}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestExecuteRejectsTamperedAnomalyAndMismatchedAgentID(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "truncated_json", data: []byte(`{"agent_id":"agent-a","records":[`)},
		{name: "records_field_not_array", data: []byte(`{"agent_id":"agent-a","records":{}}`)},
		{name: "tampered_agent_id", data: mustAnomalyJSON("agent-b")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			anomalyDir := filepath.Join(dataDir, "anomalies")
			if err := os.MkdirAll(anomalyDir, 0o700); err != nil {
				t.Fatal(err)
			}
			badPath := filepath.Join(anomalyDir, "agent-a.json")
			if err := os.WriteFile(badPath, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(badPath)
			if err != nil {
				t.Fatal(err)
			}
			code, output := runServerStartWithDataDir(t, dataDir)
			if code != 1 {
				t.Fatalf("异常 JSON 损坏或 AgentID 不匹配必须阻止启动，退出码=%d output=%s", code, output)
			}
			if !strings.Contains(output, badPath) || !strings.Contains(output, "agent-a") {
				t.Fatalf("启动错误应包含文件路径和 Agent: %s", output)
			}
			after, err := os.ReadFile(badPath)
			if err != nil || !bytes.Equal(after, before) {
				t.Fatalf("被篡改的异常记录文件必须原样保留: err=%v", err)
			}
		})
	}
}

func mustAnomalyJSON(agentID string) []byte {
	data, _ := json.Marshal(anomalyFile{
		AgentID: agentID,
		Records: []*model.AnomalyRecord{{AgentID: agentID, EventID: "event-tampered"}},
	})
	return data
}

func TestAgentDataFileRejectsSymlink(t *testing.T) {
	dataDir := t.TempDir()
	incidentDir := filepath.Join(dataDir, "incidents")
	if err := os.MkdirAll(incidentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "agent-target.json")
	targetBytes := mustIncidentSnapshot(t, "agent-link", "incident-link")
	if err := os.WriteFile(target, targetBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(incidentDir, "agent-link.json")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Skipf("当前平台/权限不支持创建符号链接: %v", err)
	}
	if _, err := NewAnomalyStore(dataDir, time.Minute); err == nil {
		t.Fatal("符号链接快照必须在安全打开时拒绝")
	} else if !strings.Contains(err.Error(), linkPath) {
		t.Fatalf("安全打开错误应包含链接路径: %v", err)
	}
	after, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(after, targetBytes) {
		t.Fatalf("拒绝符号链接时不能修改链接目标: err=%v", err)
	}
}

func TestExecuteRejectsUnreadableHostStateAndFileIdentityMismatch(t *testing.T) {
	t.Run("host_state_not_regular", func(t *testing.T) {
		dataDir := t.TempDir()
		hostDir := filepath.Join(dataDir, "hosts")
		if err := os.MkdirAll(hostDir, 0o700); err != nil {
			t.Fatal(err)
		}
		badPath := filepath.Join(hostDir, "agent-host.json")
		if err := os.Mkdir(badPath, 0o700); err != nil {
			t.Fatal(err)
		}
		code, output := runServerStartWithDataDir(t, dataDir)
		if code != 1 || !strings.Contains(output, badPath) || !strings.Contains(output, "agent-host") {
			t.Fatalf("不可读取的主机状态文件必须明确报错并拒绝启动: code=%d output=%s", code, output)
		}
	})

	for _, tc := range []struct {
		name string
		seed func(*testing.T, string)
	}{
		{name: "incident_filename_mismatch", seed: func(t *testing.T, dataDir string) {
			path := filepath.Join(dataDir, "incidents", "agent-a.json")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, mustIncidentSnapshot(t, "agent-b", "incident-b"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "host_filename_mismatch", seed: func(t *testing.T, dataDir string) {
			path := filepath.Join(dataDir, "hosts", "agent-a.json")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			data, _ := json.Marshal(model.HostState{ID: "agent-b", Hostname: "host-b"})
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			tc.seed(t, dataDir)
			code, output := runServerStartWithDataDir(t, dataDir)
			if code != 1 || !strings.Contains(output, "AgentID 不一致") {
				t.Fatalf("文件名与内部 AgentID 不一致必须拒绝启动: code=%d output=%s", code, output)
			}
		})
	}
}
