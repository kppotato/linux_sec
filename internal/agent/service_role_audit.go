package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 服务角色策略配置变更审计：版本化 + 规范化摘要 + 持久化状态核对，
// 变更后生成 BEH-029 审计事件（走既有可靠事件链路），不静默放行配置改动。

const serviceRoleStateFileName = "service-roles-state.json"

type serviceRoleState struct {
	Version    string    `json:"version"`
	Digest     string    `json:"digest"`
	ObservedAt time.Time `json:"observed_at"`
}

func serviceRoleStatePath(stateDir string) string {
	return filepath.Join(stateDir, serviceRoleStateFileName)
}

// observeServiceRoleConfig 记录当前策略版本与摘要；首次运行只建立基线，
// 后续版本或摘要变化返回 changed=true 及旧版本/摘要，供生成配置变更审计事件。
func observeServiceRoleConfig(stateDir, version, digest string, now time.Time) (changed bool, oldVersion, oldDigest string, err error) {
	if stateDir == "" {
		return false, "", "", errors.New("state-dir 为空")
	}
	path := serviceRoleStatePath(stateDir)
	raw, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return false, "", "", fmt.Errorf("读取服务角色策略状态失败: %w", err)
		}
		if werr := saveServiceRoleState(stateDir, serviceRoleState{Version: version, Digest: digest, ObservedAt: now}); werr != nil {
			return false, "", "", werr
		}
		return false, "", "", nil
	}
	var st serviceRoleState
	if err := json.Unmarshal(raw, &st); err != nil {
		return false, "", "", fmt.Errorf("服务角色策略状态损坏: %w", err)
	}
	if st.Version == version && st.Digest == digest {
		return false, st.Version, st.Digest, nil
	}
	if werr := saveServiceRoleState(stateDir, serviceRoleState{Version: version, Digest: digest, ObservedAt: now}); werr != nil {
		return false, st.Version, st.Digest, werr
	}
	return true, st.Version, st.Digest, nil
}

func saveServiceRoleState(stateDir string, st serviceRoleState) error {
	dir := stateDir
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	fh, err := os.CreateTemp(dir, ".service-roles-state-*.tmp")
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
	if err := os.Rename(tmp, serviceRoleStatePath(dir)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := syncDirFn(dir); err != nil {
		return fmt.Errorf("服务角色策略状态目录 fsync 失败: %w", err)
	}
	return nil
}

func serviceRoleConfigChangeEvent(hostID, version, digest, oldVersion, oldDigest string, now time.Time) model.BehaviorEvent {
	seed := sha256.Sum256([]byte(hostID + "|" + oldDigest + "|" + digest))
	return model.BehaviorEvent{
		EventID:  "sr-" + hex.EncodeToString(seed[:])[:16],
		Time:     now,
		Rule:     "BEH-029",
		Kind:     "health",
		Severity: model.Medium,
		Score:    45,
		Title:    "服务角色策略配置变更",
		Target:   "service_roles",
		Detail:   fmt.Sprintf("服务角色策略由版本 %s(%s) 变更为 %s(%s)；请核对是否经审批、例外范围与有效期是否精确", oldVersion, shortDigest(oldDigest), version, shortDigest(digest)),
		Advice:   "立即核对配置文件版本控制记录与审批人；未授权变更需按主机完整性事件排查",
		MITRE:    "T1562.001",
		Source:   "service-role-config",
		Evidence: []model.Evidence{
			{Kind: "config_version", Value: oldVersion + " -> " + version},
			{Kind: "config_digest", Value: shortDigest(oldDigest) + " -> " + shortDigest(digest)},
			{Kind: "approval", Value: "配置变更须经版本控制与审批；默认只观察不自动加白"},
		},
	}
}

func shortDigest(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	if s == "" {
		return "none"
	}
	return s
}
