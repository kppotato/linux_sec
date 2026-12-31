package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func setupSignedConfig(t *testing.T, content string) (cfgPath, pubPath string, priv ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(dir, "config.yaml")
	pubPath = filepath.Join(dir, "config.pub")
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	signConfigFile(t, cfgPath, priv)
	return cfgPath, pubPath, priv
}

func signConfigFile(t *testing.T, cfgPath string, priv ed25519.PrivateKey) {
	t.Helper()
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, data)
	if err := os.WriteFile(cfgPath+".sig", []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadVerifiedConfigSignatureAndAntiRollback(t *testing.T) {
	cfgPath, pubPath, priv := setupSignedConfig(t, "config_version: 2\nrecent_days: 7\n")
	stateDir := t.TempDir()
	now := time.Now()
	cfg, res, err := LoadVerifiedConfig(cfgPath, pubPath, stateDir, now)
	if err != nil {
		t.Fatalf("合法签名配置应通过: %v", err)
	}
	if cfg.RecentDays != 7 || cfg.ConfigVersion != 2 || res.SignatureState != "valid" || !res.RollbackGuard {
		t.Fatalf("配置与信任结果不正确: cfg=%+v res=%+v", cfg, res)
	}
	if res.StatePath == "" {
		t.Fatal("应返回信任状态文件路径")
	}
	// 同版本同内容重复启动允许。
	if _, _, err := LoadVerifiedConfig(cfgPath, pubPath, stateDir, now.Add(time.Minute)); err != nil {
		t.Fatalf("同版本同内容应允许启动: %v", err)
	}
	// 同版本内容变化（即使重新签名）必须拒绝。
	if err := os.WriteFile(cfgPath, []byte("config_version: 2\nrecent_days: 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signConfigFile(t, cfgPath, priv)
	if _, _, err := LoadVerifiedConfig(cfgPath, pubPath, stateDir, now); err == nil {
		t.Fatal("同版本内容变化必须拒绝（防止未递增版本的静默篡改）")
	}
	// 降级回旧版本（即使签名合法）必须拒绝：使用同一公钥签旧版本，模拟回滚攻击。
	oldCfgPath := filepath.Join(filepath.Dir(cfgPath), "old-config.yaml")
	if err := os.WriteFile(oldCfgPath, []byte("config_version: 1\nrecent_days: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signConfigFile(t, oldCfgPath, priv)
	if _, _, err := LoadVerifiedConfig(oldCfgPath, pubPath, stateDir, now); err == nil {
		t.Fatal("低版本配置回滚必须拒绝")
	}
	// 递增版本并重新签名允许启动。
	if err := os.WriteFile(cfgPath, []byte("config_version: 3\nrecent_days: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signConfigFile(t, cfgPath, priv)
	cfg, res, err = LoadVerifiedConfig(cfgPath, pubPath, stateDir, now)
	if err != nil || cfg.ConfigVersion != 3 || res.SignatureState != "valid" {
		t.Fatalf("递增版本应允许升级: cfg=%+v res=%+v err=%v", cfg, res, err)
	}
}

func TestLoadVerifiedConfigRejectsTamperedOrMissingSignature(t *testing.T) {
	cfgPath, pubPath, _ := setupSignedConfig(t, "config_version: 1\nrecent_days: 7\n")
	// 篡改配置但保留旧签名。
	if err := os.WriteFile(cfgPath, []byte("config_version: 1\nrecent_days: 99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadVerifiedConfig(cfgPath, pubPath, t.TempDir(), time.Now()); err == nil {
		t.Fatal("配置内容与签名不匹配必须拒绝")
	}
	// 缺少签名文件。
	if err := os.Remove(cfgPath + ".sig"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadVerifiedConfig(cfgPath, pubPath, t.TempDir(), time.Now()); err == nil {
		t.Fatal("启用公钥但缺少签名文件必须拒绝")
	}
	// 启用签名但未设置 config_version。
	cfgPath2, pubPath2, _ := setupSignedConfig(t, "recent_days: 7\n")
	if _, _, err := LoadVerifiedConfig(cfgPath2, pubPath2, t.TempDir(), time.Now()); err == nil {
		t.Fatal("启用签名时必须要求 config_version > 0")
	}
}

func TestLoadVerifiedConfigVersionGuardWithoutSignature(t *testing.T) {
	// 未启用签名时，config_version>0 仍执行单调防回滚并持久化状态。
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	stateDir := filepath.Join(dir, "state")
	if err := os.WriteFile(cfgPath, []byte("config_version: 5\nrecent_days: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadVerifiedConfig(cfgPath, "", stateDir, time.Now()); err != nil {
		t.Fatalf("版本 5 首次应通过: %v", err)
	}
	if err := os.WriteFile(cfgPath, []byte("config_version: 4\nrecent_days: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadVerifiedConfig(cfgPath, "", stateDir, time.Now()); err == nil {
		t.Fatal("未签名配置低版本回滚仍应拒绝")
	}
	// 损坏的信任状态必须拒绝启动，不能静默重置基线。
	if err := os.WriteFile(filepath.Join(stateDir, configTrustStateFileName), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadVerifiedConfig(cfgPath, "", stateDir, time.Now()); err == nil {
		t.Fatal("损坏的信任状态必须拒绝启动")
	}
	// 未启用签名且版本为 0 时保持向后兼容，不创建信任状态。
	compatDir := t.TempDir()
	compatPath := filepath.Join(compatDir, "config.yaml")
	if err := os.WriteFile(compatPath, []byte("recent_days: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, res, err := LoadVerifiedConfig(compatPath, "", filepath.Join(compatDir, "state"), time.Now())
	if err != nil || cfg.RecentDays != 7 || res.SignatureState != "not_configured" {
		t.Fatalf("旧配置应向后兼容: cfg=%+v res=%+v err=%v", cfg, res, err)
	}
	if _, err := os.Stat(filepath.Join(compatDir, "state", configTrustStateFileName)); !os.IsNotExist(err) {
		t.Fatalf("版本 0 且未签名不应创建信任状态: %v", err)
	}
}
