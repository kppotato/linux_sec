package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestSelfMonitorIntegrityRestartAndUploadBlocked(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(dir, "sentinel-agent")
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(binPath, []byte("binary-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("recent_days: 7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m := newSelfMonitor(stateDir, "host-1", binPath, cfgPath, time.Second)
	binHash, err := hashFileBounded(binPath, selfBinaryMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", TrustedDigest: binHash}); err != nil {
		t.Fatalf("安装摘要应建立可信基线: %v", err)
	}
	up := uploadSnapshot{State: "ok"}
	st, evs := m.Observe(now, "inst-1", up, nil)
	if len(evs) != 0 || st.State != "healthy" || st.BinaryState != "unchanged" || st.ConfigState != "first_seen" {
		t.Fatalf("建立可信基线后首次自检应健康: %+v events=%+v", st, evs)
	}
	if st.BinaryBaselineSHA256 == "" || st.ConfigBaselineSHA256 == "" || st.StateDirState != "ok" {
		t.Fatalf("应记录二进制/配置基线与状态目录状态: %+v", st)
	}
	if st.BinarySHA256 != st.BinaryBaselineSHA256 {
		t.Fatalf("首次基线应与当前哈希一致: %+v", st)
	}

	// 未变化不告警。
	st, evs = m.Observe(now.Add(2*time.Second), "inst-1", up, nil)
	if len(evs) != 0 || st.BinaryState != "unchanged" || st.ConfigState != "unchanged" {
		t.Fatalf("未变化不应告警: %+v events=%+v", st, evs)
	}

	// 进程重启（实例 ID 变化）→ 重启计数 +1。
	st, evs = m.Observe(now.Add(4*time.Second), "inst-2", up, nil)
	if st.RestartCount != 1 || st.LastRestartAt.IsZero() || len(evs) != 0 {
		t.Fatalf("实例变化应计入重启且不误报完整性事件: %+v events=%+v", st, evs)
	}

	// 二进制被替换 → 完整性事件 BEH-035（只报一次，状态持续 integrity_changed）。
	if err := os.WriteFile(binPath, []byte("binary-v2-tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	st, evs = m.Observe(now.Add(6*time.Second), "inst-2", up, nil)
	if st.State != "integrity_changed" || st.BinaryState != "changed" {
		t.Fatalf("二进制变化应标记 integrity_changed: %+v", st)
	}
	if len(evs) != 1 || evs[0].Rule != "BEH-035" || evs[0].Severity != model.High || evs[0].Source != "agent-selfcheck" {
		t.Fatalf("二进制变化应产生 BEH-035: %+v", evs)
	}
	if !strings.Contains(evs[0].Detail, "本机 root") {
		t.Fatalf("事件必须声明本地基线边界: %+v", evs[0])
	}
	st, evs = m.Observe(now.Add(8*time.Second), "inst-2", up, nil)
	if len(evs) != 0 || st.State != "integrity_changed" || st.BinaryState != "changed" {
		t.Fatalf("同一变化不重复告警且状态持续可见: %+v events=%+v", st, evs)
	}

	// 配置变化 → 同样产生 BEH-035 并保持 integrity_changed。
	if err := os.WriteFile(cfgPath, []byte("recent_days: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, evs = m.Observe(now.Add(10*time.Second), "inst-2", up, nil)
	if st.ConfigState != "changed" || len(evs) != 1 || !strings.Contains(evs[0].Title, "配置文件") {
		t.Fatalf("配置变化应产生配置完整性事件: %+v events=%+v", st, evs)
	}

	// 上报连续失败 3 次 → upload_blocked + 事件；但完整性变化优先级更高，单独验证新监控。
	tr := &uploadTracker{}
	for i := 0; i < 3; i++ {
		tr.RecordFailure(now, os.ErrDeadlineExceeded)
	}
	snap := tr.Snapshot()
	if snap.State != "blocked" || snap.Failures != 3 {
		t.Fatalf("连续失败 3 次应判 blocked: %+v", snap)
	}
	m2 := newSelfMonitor(t.TempDir(), "host-2", binPath, "", time.Second)
	binHash2, _ := hashFileBounded(binPath, selfBinaryMaxBytes)
	if err := m2.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", TrustedDigest: binHash2}); err != nil {
		t.Fatal(err)
	}
	st2, evs2 := m2.Observe(now, "inst-9", snap, nil)
	if st2.State != "upload_blocked" || st2.UploadState != "blocked" {
		t.Fatalf("上报阻断应体现在自身状态: %+v", st2)
	}
	if len(evs2) != 1 || evs2[0].Rule != "BEH-035" || !strings.Contains(evs2[0].Title, "上报") {
		t.Fatalf("上报阻断应产生 BEH-035: %+v", evs2)
	}
	tr.RecordSuccess(now)
	if s := tr.Snapshot(); s.State != "ok" || s.Failures != 0 {
		t.Fatalf("成功后应清零连续失败: %+v", s)
	}

	// 关键模块降级 → degraded。
	m3 := newSelfMonitor(t.TempDir(), "host-3", binPath, "", time.Second)
	if err := m3.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", TrustedDigest: binHash2}); err != nil {
		t.Fatal(err)
	}
	st3, _ := m3.Observe(now, "inst-10", uploadSnapshot{State: "ok"}, []string{"audit:tampered"})
	if st3.State != "degraded" || len(st3.DegradedModules) != 1 {
		t.Fatalf("模块降级应体现在自身状态: %+v", st3)
	}
}

func TestSelfMonitorStateDirAbnormal(t *testing.T) {
	dir := t.TempDir()
	notDir := filepath.Join(dir, "state-file")
	if err := os.WriteFile(notDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := &selfMonitor{stateDir: notDir}
	if got := m.checkStateDir(); got != "not_writable" {
		t.Fatalf("状态目录为普通文件应判 not_writable: %s", got)
	}
	if got := (&selfMonitor{stateDir: filepath.Join(dir, "missing")}).checkStateDir(); got != "not_writable" {
		t.Fatalf("状态目录不存在应判 not_writable: %s", got)
	}
}

func TestDegradedModuleNamesBounded(t *testing.T) {
	cs := model.CollectStatus{
		Coverage: []model.ModuleCoverage{
			{Module: "audit", Configured: true, Effective: false, Health: "partial"},
			{Module: "process", Configured: true, Effective: true, Health: "healthy"},
			{Module: "file", Configured: true, Effective: false, Health: "degraded"},
		},
		Audit: &model.AuditHealth{State: "tampered"},
	}
	got := degradedModuleNames(cs)
	if len(got) != 3 || got[0] != "audit:partial" || got[2] != "audit:tampered" {
		t.Fatalf("应汇总未生效模块与 Audit 状态: %v", got)
	}
}

func TestSelfMonitorExposesConfigTrust(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "agent-bin")
	if err := os.WriteFile(bin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	m := newSelfMonitor(stateDir, "host-trust", bin, "", time.Second)
	m.SetConfigTrust(4, "valid", "deadbeef")
	st, _ := m.Observe(time.Now(), "inst-1", uploadSnapshot{State: "ok"}, nil)
	if st.ConfigVersion != 4 || st.ConfigSignature != "valid" || st.ConfigDigest != "deadbeef" {
		t.Fatalf("自身健康状态应包含配置信任校验结果: %+v", st)
	}
}
