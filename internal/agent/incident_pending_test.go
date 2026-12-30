package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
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

func TestCorruptPendingBatchIsNotOverwrittenOrRenamed(t *testing.T) {
	dir := t.TempDir()
	path := incidentPendingBatchPath(dir)
	content := []byte("{broken-pending")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := loadIncidentPendingBatch(dir); err == nil || !ok {
		t.Fatalf("损坏 pending batch 应返回错误: ok=%v err=%v", ok, err)
	}
	// 原路径与内容必须保持不变（不重命名、不覆盖），确保锁定期间现场完整。
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(content) {
		t.Fatalf("损坏 pending batch 原文件不得被修改: err=%v content=%q", err, got)
	}
}

func TestSpoolIncidentBatchDeterministicNameAndConflict(t *testing.T) {
	resetSpoolIndexes()
	dir := t.TempDir()
	rep := &model.IncidentReport{
		AgentID: "a", SentAt: time.Now(), AgentInstanceID: "inst-sp", BatchSeq: 5,
		Nodes: []model.IntrusionNode{{IncidentID: "i1", AgentID: "a", State: model.StateOpen}},
	}
	p1, err := spoolIncidents(dir, rep)
	if err != nil {
		t.Fatalf("首次暂存失败: %v", err)
	}
	if filepath.Base(p1) != "incident-inst-sp-5.json" {
		t.Fatalf("spool 文件名应包含实例 ID 与批次序号: %s", filepath.Base(p1))
	}
	// 相同内容重复暂存：幂等复用已有文件，不产生重复文件。
	p2, err := spoolIncidents(dir, rep)
	if err != nil || p2 != p1 {
		t.Fatalf("相同批次重复暂存应幂等: p1=%s p2=%s err=%v", p1, p2, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("相同批次不应产生重复 spool 文件: %d", len(entries))
	}
	// 同实例同序号但内容不同：必须报完整性冲突且不覆盖原文件。
	rep2 := *rep
	rep2.Nodes = []model.IntrusionNode{{IncidentID: "i2", AgentID: "a", State: model.StateOpen}}
	if _, err := spoolIncidents(dir, &rep2); !errors.Is(err, ErrIncidentBatchConflict) {
		t.Fatalf("同实例同序号不同内容应报完整性冲突: %v", err)
	}
	meta, payload, ok := spoolRead(p1)
	if !ok || meta.PayloadHash == "" {
		t.Fatalf("冲突后原 spool 文件应保持完整可读: ok=%v meta=%+v", ok, meta)
	}
	if !bytes.Contains(payload, []byte(`"i1"`)) || bytes.Contains(payload, []byte(`"i2"`)) {
		t.Fatalf("冲突不得覆盖原 spool 内容: %s", payload)
	}
	// 不同序号生成独立文件。
	rep3 := *rep
	rep3.BatchSeq = 6
	p3, err := spoolIncidents(dir, &rep3)
	if err != nil || p3 == p1 {
		t.Fatalf("不同批次序号应生成不同 spool 文件: p1=%s p3=%s err=%v", p1, p3, err)
	}
}
