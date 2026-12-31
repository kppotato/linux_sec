package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/config"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func setupBinaryTrustFixture(t *testing.T) (binPath, stateDir string, priv ed25519.PrivateKey, pubPath string) {
	t.Helper()
	dir := t.TempDir()
	stateDir = filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath = filepath.Join(dir, "sentinel-agent")
	if err := os.WriteFile(binPath, []byte("agent-binary-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	pub, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPath = filepath.Join(dir, "binary.pub")
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	priv = privKey
	return
}

func signBinary(t *testing.T, binPath string, priv ed25519.PrivateKey) {
	t.Helper()
	data, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, data)
	if err := os.WriteFile(binPath+".sig", []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBinaryTrustFirstRunUnverifiedNeverAutoTrusts(t *testing.T) {
	bin, stateDir, _, _ := setupBinaryTrustFixture(t)
	now := time.Now()
	m := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := m.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	st, evs := m.Observe(now, "inst-1", uploadSnapshot{State: "ok"}, nil)
	if st.State != "unverified" || st.BinaryState != "first_seen_unverified" || st.BinaryTrustState != "unverified" {
		t.Fatalf("首次运行无可信来源必须 unverified，不得自动信任: %+v", st)
	}
	if st.BinaryBaselineSHA256 != "" || st.BinaryApprovalStatus != "unverified" {
		t.Fatalf("未验证首次运行不得写入可信基线: %+v", st)
	}
	if len(evs) != 1 || evs[0].Rule != "BEH-035" || evs[0].Severity != model.Medium {
		t.Fatalf("首次未验证应产生 BEH-035 Medium: %+v", evs)
	}
	// 同摘要不重复告警。
	st2, evs2 := m.Observe(now.Add(2*time.Second), "inst-1", uploadSnapshot{State: "ok"}, nil)
	if len(evs2) != 0 || st2.BinaryState != "first_seen_unverified" {
		t.Fatalf("未验证状态稳定时不应重复告警: %+v events=%+v", st2, evs2)
	}
	// 状态文件不应包含可信基线字段。
	raw, err := os.ReadFile(filepath.Join(stateDir, selfStateFileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"binary_baseline_sha256": "`) {
		t.Fatalf("未验证状态不得写入可信基线: %s", string(raw))
	}
}

func TestBinaryTrustExternalDigestAndAdminApproval(t *testing.T) {
	bin, stateDir, _, _ := setupBinaryTrustFixture(t)
	now := time.Now()
	hash, err := hashFileBounded(bin, selfBinaryMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	// 摘要不一致必须拒绝启动。
	mBad := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := mBad.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", TrustedDigest: "deadbeef"}); err == nil {
		t.Fatal("安装摘要不一致必须拒绝")
	}
	// 正确摘要建立可信基线。
	m := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := m.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", TrustedDigest: hash}); err != nil {
		t.Fatal(err)
	}
	st, evs := m.Observe(now, "inst-1", uploadSnapshot{State: "ok"}, nil)
	if st.State != "healthy" || st.BinaryState != "unchanged" || st.BinaryTrustSource != "external_digest" ||
		st.BinaryApprovalStatus != "approved" || len(evs) != 0 {
		t.Fatalf("外部摘要应建立可信基线并健康: %+v events=%+v", st, evs)
	}

	// 未验证状态经管理员审批升级为可信：错误摘要拒绝，正确摘要生效。
	bin2, stateDir2, _, _ := setupBinaryTrustFixture(t)
	m2 := newSelfMonitor(stateDir2, "h2", bin2, "", time.Second)
	if err := m2.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	if err := m2.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", ApproveSHA256: "wrong"}); err == nil {
		t.Fatal("审批摘要不一致必须拒绝")
	}
	hash2, _ := hashFileBounded(bin2, selfBinaryMaxBytes)
	if err := m2.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", ApproveSHA256: hash2}); err != nil {
		t.Fatalf("管理员审批应成功: %v", err)
	}
	st2, _ := m2.Observe(now.Add(2*time.Second), "inst-2", uploadSnapshot{State: "ok"}, nil)
	if st2.State != "healthy" || st2.BinaryTrustSource != "admin_approval" || st2.BinaryBaselineSHA256 != hash2 {
		t.Fatalf("审批后应建立可信基线: %+v", st2)
	}
}

func TestBinaryTrustSignatureUpgradeDowngradeAndTamper(t *testing.T) {
	bin, stateDir, priv, pubPath := setupBinaryTrustFixture(t)
	now := time.Now()
	signBinary(t, bin, priv)
	m := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := m.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", PubKeyPath: pubPath}); err != nil {
		t.Fatalf("有效发布签名应建立可信基线: %v", err)
	}
	st, _ := m.Observe(now, "inst-1", uploadSnapshot{State: "ok"}, nil)
	if st.State != "healthy" || !st.BinarySignatureVerified || st.BinaryPublisher == "" || st.BinaryTrustSource != "release_signature" {
		t.Fatalf("签名信任字段不完整: %+v", st)
	}
	v1Hash := st.BinarySHA256

	// 未授权替换：无签名/无摘要，不更新基线，运行期报 changed。
	if err := os.WriteFile(bin, []byte("agent-binary-tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	mTamper := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := mTamper.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0"}); err != nil {
		t.Fatalf("未授权变化不应阻止启动（由运行期上报）: %v", err)
	}
	stT, evs := mTamper.Observe(now, "inst-1", uploadSnapshot{State: "ok"}, nil)
	if stT.BinaryState != "changed" || stT.State != "integrity_changed" || stT.BinaryBaselineSHA256 != v1Hash || len(evs) != 1 {
		t.Fatalf("未授权替换必须保持旧基线并告警: %+v events=%+v", stT, evs)
	}

	// 正常升级：签名有效且版本递增。
	if err := os.WriteFile(bin, []byte("agent-binary-v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	signBinary(t, bin, priv)
	mUp := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := mUp.InitBinaryTrust(now, binaryTrustOptions{Version: "1.1.0", PubKeyPath: pubPath}); err != nil {
		t.Fatalf("签名有效且版本递增应允许升级: %v", err)
	}
	stUp, _ := mUp.Observe(now.Add(2*time.Second), "inst-1", uploadSnapshot{State: "ok"}, nil)
	if stUp.BinaryState != "unchanged" || stUp.BinaryTrustState != "upgraded" || stUp.BinaryTrustVersion != "1.1.0" {
		t.Fatalf("升级后应更新可信基线: %+v", stUp)
	}

	// 降级运行：签名有效但版本降低 → 拒绝启动。
	if err := os.WriteFile(bin, []byte("agent-binary-v1-old"), 0o755); err != nil {
		t.Fatal(err)
	}
	signBinary(t, bin, priv)
	mDown := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := mDown.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", PubKeyPath: pubPath}); err == nil || !strings.Contains(err.Error(), "降级") {
		t.Fatalf("降级版本必须拒绝启动: %v", err)
	}
	// 同版本摘要变化：拒绝启动。
	if err := os.WriteFile(bin, []byte("agent-binary-v2-rebuilt"), 0o755); err != nil {
		t.Fatal(err)
	}
	signBinary(t, bin, priv)
	mSame := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := mSame.InitBinaryTrust(now, binaryTrustOptions{Version: "1.1.0", PubKeyPath: pubPath}); err == nil || !strings.Contains(err.Error(), "同版本") {
		t.Fatalf("同版本摘要变化必须拒绝启动: %v", err)
	}
}

func TestBinaryTrustStateMissingOrCorruptNotSilentlyRebuilt(t *testing.T) {
	bin, stateDir, _, _ := setupBinaryTrustFixture(t)
	now := time.Now()
	hash, _ := hashFileBounded(bin, selfBinaryMaxBytes)
	m := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := m.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", TrustedDigest: hash}); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(stateDir, selfStateFileName)
	// 状态文件被删除：不得静默恢复为可信，只能进入未验证并告警。
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	mDel := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := mDel.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	stDel, evsDel := mDel.Observe(now, "inst-1", uploadSnapshot{State: "ok"}, nil)
	if stDel.BinaryTrustState != "unverified" || stDel.State != "unverified" || len(evsDel) == 0 {
		t.Fatalf("状态文件丢失不得静默重建可信基线: %+v events=%+v", stDel, evsDel)
	}
	// 状态文件损坏：保留原文件，拒绝重建可信基线并上报。
	if err := os.WriteFile(statePath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	mBad := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := mBad.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", TrustedDigest: hash}); err != nil {
		t.Fatalf("损坏状态应进入 invalid 运行期上报而非自动重建: %v", err)
	}
	stBad, evsBad := mBad.Observe(now, "inst-1", uploadSnapshot{State: "ok"}, nil)
	if stBad.State != "integrity_changed" || stBad.BinaryState != "trust_state_invalid" || stBad.BinaryTrustState != "invalid" {
		t.Fatalf("损坏状态必须标记 invalid 并拒绝自动重建: %+v", stBad)
	}
	if len(evsBad) != 1 || evsBad[0].Rule != "BEH-035" || !strings.Contains(evsBad[0].Title, "信任状态损坏") {
		t.Fatalf("损坏状态应产生 BEH-035: %+v", evsBad)
	}
	raw, err := os.ReadFile(statePath)
	if err != nil || string(raw) != "{corrupt" {
		t.Fatalf("损坏状态文件必须原样保留作为证据: %q err=%v", string(raw), err)
	}
	// 校验签名公钥缺失/无效：拒绝启动。
	if err := os.WriteFile(statePath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	mSig := newSelfMonitor(stateDir, "h1", bin, "", time.Second)
	if err := mSig.InitBinaryTrust(now, binaryTrustOptions{Version: "1.0.0", PubKeyPath: filepath.Join(t.TempDir(), "missing.pub")}); err == nil {
		t.Fatal("公钥文件缺失时启用 --binary-pubkey 必须拒绝启动")
	}
	// 确保 config 包仍可加载公钥（引用避免未使用）。
	if _, err := config.LoadEd25519PublicKeyFile(filepath.Join(t.TempDir(), "missing.pub")); err == nil {
		t.Fatal("缺失公钥应报错")
	}
}
