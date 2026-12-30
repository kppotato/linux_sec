package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// Pending Batch 状态：批次序号与报告内容绑定为同一个可恢复的持久化单元。
const (
	incidentBatchStateAllocated            = "allocated"              // 序号与内容已绑定落盘，等待送达或进入 spool
	incidentBatchStateSpooled              = "spooled"                // 报告已可靠进入 spool
	incidentBatchStateDelivered            = "delivered"              // 服务端已 durable ACK
	incidentBatchStateContentPersistFailed = "content_persist_failed" // 已分配序号但未能持久化报告内容
	incidentBatchStateUncertain            = "uncertain"              // 批次状态不确定（pending 文件损坏或实例冲突）
)

// incidentPendingBatch 是序号与报告内容的持久化单元：
// 先原子写入 pending batch，再持久化序号，随后才发送/入 spool；
// 进程重启后若发现 pending batch，会沿用同一批次序号重试，避免序号已消耗但内容丢失产生真实缺口。
type incidentPendingBatch struct {
	InstanceID string                `json:"instance_id"`
	BatchSeq   uint64                `json:"batch_seq"`
	State      string                `json:"state"`
	Report     *model.IncidentReport `json:"report,omitempty"`
	CreatedAt  time.Time             `json:"created_at"`
	UpdatedAt  time.Time             `json:"updated_at"`
	LastError  string                `json:"last_error,omitempty"`
}

func incidentPendingBatchPath(stateDir string) string {
	return filepath.Join(stateDir, "incident-pending-batch.json")
}

// saveIncidentPendingBatch 原子持久化 pending batch：
// 独占临时文件 → 完整写入 → fsync 临时文件 → rename → fsync 状态目录。
func saveIncidentPendingBatch(stateDir string, pb *incidentPendingBatch) error {
	if pb == nil || pb.Report == nil {
		return errors.New("pending batch 缺少报告内容")
	}
	data, err := json.Marshal(pb)
	if err != nil {
		return fmt.Errorf("编码 pending batch 失败: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return fmt.Errorf("创建状态目录失败: %w", err)
	}
	f, err := os.CreateTemp(stateDir, "incident-pending-*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时 pending batch 文件失败: %w", err)
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("设置临时 pending batch 权限失败: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("写入临时 pending batch 失败: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync 临时 pending batch 失败: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("关闭临时 pending batch 失败: %w", err)
	}
	if err := os.Rename(tmp, incidentPendingBatchPath(stateDir)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("替换 pending batch 文件失败: %w", err)
	}
	if err := syncDirFn(stateDir); err != nil {
		return fmt.Errorf("pending batch 父目录 fsync 失败（rename 结果未获持久化保证）: %w", err)
	}
	return nil
}

// loadIncidentPendingBatch 读取 pending batch；文件不存在返回 (nil,false,nil)。
// 文件存在但无法读取/解析时返回错误（存在=true），由调用方按不确定状态处理并保留现场。
func loadIncidentPendingBatch(stateDir string) (*incidentPendingBatch, bool, error) {
	b, err := os.ReadFile(incidentPendingBatchPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, fmt.Errorf("读取 pending batch 失败: %w", err)
	}
	var pb incidentPendingBatch
	if err := json.Unmarshal(b, &pb); err != nil {
		return nil, true, fmt.Errorf("pending batch JSON 损坏: %w", err)
	}
	if pb.InstanceID == "" || pb.BatchSeq == 0 || pb.Report == nil {
		return nil, true, errors.New("pending batch 缺少必要字段(instance_id/batch_seq/report)")
	}
	if pb.Report.BatchSeq != pb.BatchSeq || pb.Report.AgentInstanceID != pb.InstanceID {
		return nil, true, fmt.Errorf("pending batch 与报告内容序号/实例不一致: batch=%d report_seq=%d instance=%s report_instance=%s",
			pb.BatchSeq, pb.Report.BatchSeq, pb.InstanceID, pb.Report.AgentInstanceID)
	}
	return &pb, true, nil
}

// deleteIncidentPendingBatch 删除已送达/已入 spool 的 pending batch，并 fsync 状态目录。
func deleteIncidentPendingBatch(stateDir string) error {
	err := os.Remove(incidentPendingBatchPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDirFn(stateDir)
}

// preserveCorruptPendingBatch 将损坏或实例冲突的 pending batch 改名保留现场（不静默删除）。
func preserveCorruptPendingBatch(stateDir, suffix string) (string, error) {
	src := incidentPendingBatchPath(stateDir)
	dst := filepath.Join(stateDir, fmt.Sprintf("incident-pending-batch.%s.%d.json", suffix, time.Now().UnixNano()))
	if err := os.Rename(src, dst); err != nil {
		return "", err
	}
	if err := syncDirFn(stateDir); err != nil {
		return dst, err
	}
	return dst, nil
}

// sendOrSpoolIncidentBatch 尝试送达批次：成功返回 delivered；
// 推送失败但可靠写入 spool 返回 spooled；两者都失败返回 allocated（pending batch 文件保留）。
func sendOrSpoolIncidentBatch(ctx context.Context, opt Options, pb *incidentPendingBatch) (state string, pushErr, spoolErr error, spoolPath string) {
	if err := pushIncidents(ctx, opt, pb.Report); err == nil {
		return incidentBatchStateDelivered, nil, nil, ""
	} else {
		pushErr = err
	}
	path, err := spoolIncidents(opt.SpoolDir, pb.Report)
	if err == nil {
		return incidentBatchStateSpooled, pushErr, nil, path
	}
	return incidentBatchStateAllocated, pushErr, err, ""
}
