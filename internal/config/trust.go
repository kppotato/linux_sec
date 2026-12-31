package config

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 配置签名与防回滚：
//   - 可选 Ed25519 分离签名（<config>.sig，base64 或 hex），公钥由 --config-pubkey 受控文件提供；
//   - 先对读取到的同一份字节验签，再解析，避免验签与解析之间的 TOCTOU；
//   - config_version 单调递增并持久化摘要：低版本回滚、同版本内容变化均拒绝启动（fail-closed）。
// 边界：本地状态文件无法抵抗可同时修改配置、签名与状态文件的本机 root；需配合只读/远端受控公钥。

const configTrustStateFileName = "config-trust-state.json"

// ConfigTrustResult 配置信任校验结果（用于自身健康状态与文档展示）。
type ConfigTrustResult struct {
	Digest         string `json:"digest"`
	Version        int    `json:"version"`
	SignatureState string `json:"signature_state"` // not_configured / valid
	RollbackGuard  bool   `json:"rollback_guard"`
	StatePath      string `json:"state_path,omitempty"`
}

type configTrustState struct {
	Version           int       `json:"version"`
	Digest            string    `json:"digest"`
	SignatureVerified bool      `json:"signature_verified"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// LoadVerifiedConfig 读取配置字节 → 可选验签 → 解析 → 版本防回滚核对 → 原子持久化信任状态。
func LoadVerifiedConfig(path, pubKeyPath, stateDir string, now time.Time) (*Config, *ConfigTrustResult, error) {
	path = strings.TrimSpace(path)
	pubKeyPath = strings.TrimSpace(pubKeyPath)
	if path == "" {
		if pubKeyPath != "" {
			return nil, nil, errors.New("已配置 --config-pubkey 但未提供配置文件路径，拒绝启动")
		}
		return Default(), &ConfigTrustResult{SignatureState: "not_configured"}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && pubKeyPath == "" {
			return Default(), &ConfigTrustResult{SignatureState: "not_configured"}, nil
		}
		return nil, nil, fmt.Errorf("读取配置失败: %w", err)
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	result := &ConfigTrustResult{Digest: digest, SignatureState: "not_configured"}
	if pubKeyPath != "" {
		if err := verifyConfigSignature(data, path, pubKeyPath); err != nil {
			return nil, result, err
		}
		result.SignatureState = "valid"
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, result, err
	}
	result.Version = cfg.ConfigVersion
	if pubKeyPath != "" && cfg.ConfigVersion <= 0 {
		return nil, result, errors.New("启用配置签名校验时 config_version 必须为正整数，否则无法防止旧配置回滚")
	}
	statePath := ""
	if strings.TrimSpace(stateDir) != "" {
		statePath = filepath.Join(stateDir, configTrustStateFileName)
		result.StatePath = statePath
	}
	if statePath != "" && (cfg.ConfigVersion > 0 || pubKeyPath != "") {
		prev, hasPrev, lerr := loadConfigTrustState(statePath)
		if lerr != nil {
			return nil, result, lerr
		}
		if hasPrev {
			if cfg.ConfigVersion < prev.Version {
				return nil, result, fmt.Errorf("检测到配置回滚: 当前 config_version=%d 低于已接受版本 %d，拒绝启动", cfg.ConfigVersion, prev.Version)
			}
			if cfg.ConfigVersion == prev.Version && digest != prev.Digest {
				return nil, result, fmt.Errorf("同版本配置内容发生变化（config_version=%d），拒绝启动；请递增 config_version 并重新签名", cfg.ConfigVersion)
			}
		}
		result.RollbackGuard = true
		if err := saveConfigTrustState(statePath, configTrustState{
			Version:           cfg.ConfigVersion,
			Digest:            digest,
			SignatureVerified: result.SignatureState == "valid",
			UpdatedAt:         now,
		}); err != nil {
			return nil, result, fmt.Errorf("持久化配置信任状态失败: %w", err)
		}
	}
	return cfg, result, nil
}

func verifyConfigSignature(data []byte, configPath, pubKeyPath string) error {
	pub, err := LoadEd25519PublicKeyFile(pubKeyPath)
	if err != nil {
		return fmt.Errorf("加载配置验签公钥失败: %w", err)
	}
	sigPath := configPath + ".sig"
	rawSig, err := os.ReadFile(sigPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("缺少配置签名文件 %s（启用 --config-pubkey 时必须提供分离签名）", sigPath)
		}
		return fmt.Errorf("读取配置签名失败: %w", err)
	}
	sig, err := decodeSignature(strings.TrimSpace(string(rawSig)))
	if err != nil {
		return fmt.Errorf("配置签名格式非法: %w", err)
	}
	if !ed25519.Verify(pub, data, sig) {
		return errors.New("配置签名校验失败：配置内容与签名不匹配")
	}
	return nil
}

// VerifyDetachedSignature 使用 Ed25519 公钥文件校验分离签名文件（供 Agent 二进制等发布物复用）。
func VerifyDetachedSignature(data []byte, sigPath, pubKeyPath string) (ed25519.PublicKey, error) {
	pub, err := LoadEd25519PublicKeyFile(pubKeyPath)
	if err != nil {
		return nil, err
	}
	rawSig, err := os.ReadFile(sigPath)
	if err != nil {
		return nil, err
	}
	sig, err := decodeSignature(strings.TrimSpace(string(rawSig)))
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, data, sig) {
		return nil, errors.New("签名校验失败：内容与签名不匹配")
	}
	return pub, nil
}

// PublicKeyFingerprint 返回公钥 SHA-256 前 16 位十六进制指纹，用于标识发布者。
func PublicKeyFingerprint(pub ed25519.PublicKey) string {
	if len(pub) == 0 {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// LoadEd25519PublicKeyFile 加载 Ed25519 公钥（32 字节原始内容/hex/base64/PKIX PEM）。
func LoadEd25519PublicKeyFile(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.Contains(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, errors.New("公钥 PEM 解析失败")
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("公钥解析失败: %w", err)
		}
		ed, ok := pub.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("公钥不是 Ed25519")
		}
		return ed, nil
	}
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	if b, err := hex.DecodeString(trimmed); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, errors.New("公钥必须为 32 字节原始内容、64 位 hex、base64 或 Ed25519 PKIX PEM")
}

func decodeSignature(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	return nil, fmt.Errorf("签名必须为 %d 字节的 base64 或 hex", ed25519.SignatureSize)
}

func loadConfigTrustState(path string) (configTrustState, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return configTrustState{}, false, nil
		}
		return configTrustState{}, false, fmt.Errorf("读取配置信任状态失败: %w", err)
	}
	var st configTrustState
	if err := json.Unmarshal(raw, &st); err != nil {
		return configTrustState{}, false, fmt.Errorf("配置信任状态损坏（拒绝在不确定状态下启动）: %w", err)
	}
	if st.Version <= 0 || st.Digest == "" {
		return configTrustState{}, false, errors.New("配置信任状态缺少版本或摘要（拒绝在不确定状态下启动）")
	}
	return st, true, nil
}

func saveConfigTrustState(path string, st configTrustState) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	fh, err := os.CreateTemp(dir, ".config-trust-state-*.tmp")
	if err != nil {
		return err
	}
	tmp := fh.Name()
	if err := fh.Chmod(0o600); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := fh.Write(raw); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := fh.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if dirFile, derr := os.Open(dir); derr == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}
