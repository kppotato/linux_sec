package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// ErrIncidentBatchConflict 表示 Spool 中已存在同实例、同批次序号但内容摘要不同的入侵批次文件。
// 这属于完整性冲突：不能覆盖、不能当作同一批次，必须进入完整性锁定状态并人工核对。
var ErrIncidentBatchConflict = errors.New("spool 中已存在同实例同序号但内容不同的入侵批次")

// incidentBatchSpoolName 生成确定性 Spool 文件名：包含实例 ID 与批次序号，
// 使同一批次重复暂存可被识别（相同摘要幂等复用，不同摘要报完整性冲突）。
func incidentBatchSpoolName(rep *model.IncidentReport) string {
	inst := rep.AgentInstanceID
	if inst == "" {
		inst = "legacy"
	}
	inst = sanitizeID(inst)
	if inst == "" {
		inst = "legacy"
	}
	return fmt.Sprintf("incident-%s-%d.json", inst, rep.BatchSeq)
}

// spoolIncidentBatch 以确定性文件名暂存入侵节点批次：
//   - 文件已存在且 payload 摘要一致：视为同一批次重复暂存，直接返回已有路径（不产生重复文件）；
//   - 文件已存在但摘要不同或已损坏：返回 ErrIncidentBatchConflict，不覆盖原文件；
//   - 文件不存在：按 spool 原子写入流程（临时文件 → fsync → rename → 目录 fsync）落盘。
func spoolIncidentBatch(dir string, rep *model.IncidentReport) (string, error) {
	if rep == nil {
		return "", errors.New("入侵批次报告为空")
	}
	data, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	name := incidentBatchSpoolName(rep)
	path := filepath.Join(dir, name)
	if _, statErr := os.Stat(path); statErr == nil {
		meta, existing, ok := spoolRead(path)
		if !ok {
			return "", fmt.Errorf("%w: 现有 spool 文件损坏或 payload_hash 校验失败 path=%s", ErrIncidentBatchConflict, path)
		}
		if meta.PayloadHash == sha256Hex(data) && bytes.Equal(existing, data) {
			return path, nil
		}
		return "", fmt.Errorf("%w: instance=%s batch_seq=%d path=%s existing_sha=%s new_sha=%s",
			ErrIncidentBatchConflict, rep.AgentInstanceID, rep.BatchSeq, path, meta.PayloadHash, sha256Hex(data))
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", fmt.Errorf("检查已有 spool 批次文件失败: %w", statErr)
	}
	meta := spoolMetadata{
		Severity:       "high",
		EventType:      "incident",
		CreatedAt:      time.Now().UTC(),
		DeliveryStatus: "pending",
	}
	return spoolWriteMetaNamed(dir, "incident-", name, meta, data, true, 0)
}
