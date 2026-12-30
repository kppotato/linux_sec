package agent

import (
	"errors"
	"os"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func testPendingBatch(seq uint64, inst string) *incidentPendingBatch {
	return &incidentPendingBatch{
		InstanceID: inst,
		BatchSeq:   seq,
		State:      incidentBatchStateAllocated,
		Report: &model.IncidentReport{
			AgentID: "a", SentAt: time.Now(), AgentInstanceID: inst, BatchSeq: seq,
			Nodes: []model.IntrusionNode{{IncidentID: "inc-p", AgentID: "a", State: model.StateOpen}},
		},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
}

func TestIncidentPendingBatchRoundTripAndDirSyncFailure(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := loadIncidentPendingBatch(dir); err != nil || ok {
		t.Fatalf("无 pending batch 时应返回不存在: ok=%v err=%v", ok, err)
	}
	pb := testPendingBatch(7, "inst-p")
	if err := saveIncidentPendingBatch(dir, pb); err != nil {
		t.Fatalf("保存 pending batch 失败: %v", err)
	}
	got, ok, err := loadIncidentPendingBatch(dir)
	if err != nil || !ok || got.BatchSeq != 7 || got.InstanceID != "inst-p" || got.Report == nil {
		t.Fatalf("读取 pending batch 不正确: ok=%v err=%v got=%+v", ok, err, got)
	}
	if err := deleteIncidentPendingBatch(dir); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := loadIncidentPendingBatch(dir); err != nil || ok {
		t.Fatalf("删除后应不存在: ok=%v err=%v", ok, err)
	}

	// 状态目录 fsync 失败必须返回错误（rename 后未获持久化保证）。
	orig := syncDirFn
	syncDirFn = func(string) error { return errors.New("injected pending dir sync failure") }
	if err := saveIncidentPendingBatch(dir, pb); err == nil {
		t.Fatal("pending batch 父目录 fsync 失败必须返回错误")
	}
	syncDirFn = orig
	if err := saveIncidentPendingBatch(dir, pb); err != nil {
		t.Fatalf("恢复后保存失败: %v", err)
	}
}

func TestIncidentPendingBatchRejectsCorruptAndMismatch(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(incidentPendingBatchPath(dir), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := loadIncidentPendingBatch(dir); err == nil || !ok {
		t.Fatalf("损坏 pending batch 应返回存在且错误: ok=%v err=%v", ok, err)
	}
	// 保留现场（改名而非删除）。
	if preserved, err := preserveCorruptPendingBatch(dir, "corrupt"); err != nil || preserved == "" {
		t.Fatalf("保留损坏 pending batch 失败: %q %v", preserved, err)
	}
	if _, ok, _ := loadIncidentPendingBatch(dir); ok {
		t.Fatal("保留后原路径不应再有 pending batch")
	}
	// 报告序号与 pending 序号不一致：视为不确定状态错误。
	pb := testPendingBatch(9, "inst-m")
	pb.Report.BatchSeq = 8
	if err := saveIncidentPendingBatch(dir, pb); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := loadIncidentPendingBatch(dir); err == nil || !ok {
		t.Fatalf("序号不一致的 pending batch 应返回错误: ok=%v err=%v", ok, err)
	}
	// 实例不一致同样拒绝。
	pb = testPendingBatch(9, "inst-m")
	pb.Report.AgentInstanceID = "other"
	if err := saveIncidentPendingBatch(dir, pb); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := loadIncidentPendingBatch(dir); err == nil || !ok {
		t.Fatalf("实例不一致的 pending batch 应返回错误: ok=%v err=%v", ok, err)
	}
}
