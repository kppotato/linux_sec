package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestIncidentCommitRestartRecoveryAtPersistenceBoundaries(t *testing.T) {
	cases := []struct {
		name          string
		inject        func(*AnomalyStore, error)
		wantRecovered bool
	}{
		{
			name: "incident snapshot only; rebuild host snapshot",
			inject: func(s *AnomalyStore, failure error) {
				s.writeHostSnapshot = func(string, []byte) error { return failure }
			},
			wantRecovered: true,
		},
		{
			name: "before incident rename; abort pending and allow retry",
			inject: func(s *AnomalyStore, failure error) {
				s.inc.writeSnapshot = func(string, []byte) error { return failure }
			},
			wantRecovered: false,
		},
		{
			name: "both snapshots written; finalize commit record",
			inject: func(s *AnomalyStore, failure error) {
				writes := 0
				s.writeIncidentCommitFn = func(path string, data []byte) error {
					writes++
					if writes == 3 { // baseline, pending, then final commit marker
						return failure
					}
					return atomicWritePrivate(path, data)
				}
			},
			wantRecovered: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := NewAnomalyStore(dir, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			failure := errors.New("injected persistence boundary failure")
			tc.inject(store, failure)
			now := time.Now().Truncate(time.Second)
			node := sampleIncident("commit-recovery-incident", model.StateOpen, now)
			node.AgentID = "commit-recovery-agent"
			report := &model.IncidentReport{
				AgentID: "commit-recovery-agent",
				SentAt:  now,
				Nodes:   []model.IntrusionNode{node},
			}
			if _, err := store.ApplyIncidents(report); err == nil {
				t.Fatal("中间持久化故障必须阻止 durable 成功")
			}

			recovered, err := NewAnomalyStore(dir, time.Minute)
			if err != nil {
				t.Fatalf("重启恢复校验失败: %v", err)
			}
			defer recovered.Close()
			_, found := recovered.GetIncident(report.AgentID, report.Nodes[0].IncidentID)
			if found != tc.wantRecovered {
				t.Fatalf("恢复节点存在=%v，期望=%v", found, tc.wantRecovered)
			}
			record := recovered.incidentCommits[report.AgentID]
			if record.Pending != nil {
				t.Fatal("恢复完成后不应遗留 pending 提交")
			}
			if tc.wantRecovered {
				if record.EventCommitSeq != 1 || record.IncidentSnapshotVersion != 1 || record.HostSnapshotVersion != 1 {
					t.Fatalf("恢复后提交序号/快照版本不匹配: %+v", record)
				}
				host, _, ok := recovered.GetHost(report.AgentID)
				if !ok || host.ActiveIncidents != 1 || host.IncidentSnapshotVersion != 1 || host.HostSnapshotVersion != 1 {
					t.Fatalf("恢复后主机快照未与入侵快照配对: %+v", host)
				}
			} else if record.EventCommitSeq != 0 || record.IncidentSnapshotVersion != 0 || record.HostSnapshotVersion != 0 {
				t.Fatalf("未执行事务不应推进提交序号: %+v", record)
			}
		})
	}
}

func TestIncidentCommitRejectsMismatchedHostSnapshotVersion(t *testing.T) {
	dir := t.TempDir()
	store, err := NewAnomalyStore(dir, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	node := sampleIncident("version-mismatch-incident", model.StateOpen, now)
	node.AgentID = "version-mismatch-agent"
	if _, err := store.ApplyIncidents(&model.IncidentReport{
		AgentID: "version-mismatch-agent", SentAt: now, Nodes: []model.IntrusionNode{node},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	host, _, ok := store.GetHost("version-mismatch-agent")
	if !ok {
		t.Fatal("expected host snapshot")
	}
	host.HostSnapshotVersion++
	data, err := json.Marshal(host)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(store.hostPath(host.ID), data); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAnomalyStore(dir, time.Minute); err == nil {
		t.Fatal("host snapshot version mismatch must fail closed")
	}
}

func TestIncidentCommitRejectsChangedIncidentSnapshot(t *testing.T) {
	dir := t.TempDir()
	store, err := NewAnomalyStore(dir, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	node := sampleIncident("digest-mismatch-incident", model.StateOpen, now)
	node.AgentID = "digest-mismatch-agent"
	if _, err := store.ApplyIncidents(&model.IncidentReport{
		AgentID: "digest-mismatch-agent", SentAt: now, Nodes: []model.IntrusionNode{node},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	path := store.inc.path("digest-mismatch-agent")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n') // valid JSON whitespace, but not the committed snapshot bytes
	if err := atomicWrite(path, data); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAnomalyStore(dir, time.Minute); err == nil {
		t.Fatal("incident snapshot digest mismatch must fail closed")
	}
}

func TestIncidentCommitRejectsChangedAuthoritativeHostCounts(t *testing.T) {
	dir := t.TempDir()
	store, err := NewAnomalyStore(dir, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	node := sampleIncident("count-mismatch-incident", model.StateOpen, now)
	node.AgentID = "count-mismatch-agent"
	if _, err := store.ApplyIncidents(&model.IncidentReport{
		AgentID: "count-mismatch-agent", SentAt: now, Nodes: []model.IntrusionNode{node},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	host, _, ok := store.GetHost("count-mismatch-agent")
	if !ok {
		t.Fatal("expected host snapshot")
	}
	host.ActiveIncidents = 0
	data, err := json.Marshal(host)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(store.hostPath(host.ID), data); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAnomalyStore(dir, time.Minute); err == nil {
		t.Fatal("authoritative incident count mismatch must fail closed")
	}
}

func TestIncidentCommitRetryReconfirmsIncidentDirSyncAfterDirSyncFailure(t *testing.T) {
	dir := t.TempDir()
	store, err := NewAnomalyStore(dir, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	node := sampleIncident("dirsync-incident", model.StateOpen, now)
	node.AgentID = "dirsync-agent"
	report := &model.IncidentReport{
		AgentID: "dirsync-agent",
		SentAt:  now,
		Nodes:   []model.IntrusionNode{node},
	}

	dirSyncs := 0
	failNext := true
	store.inc.writeSnapshot = func(path string, data []byte) error {
		h := defaultPersistHooks()
		h.DirSync = func(d *os.File) error {
			dirSyncs++
			if failNext {
				failNext = false
				return errors.New("injected incident dir fsync failure")
			}
			return dirSyncDefault(d)
		}
		return atomicWritePrivateWithHooks(path, data, h)
	}

	if _, err := store.ApplyIncidents(report); err == nil ||
		!errors.Is(err, errIncidentPersistenceIndeterminate) || !errors.Is(err, errDirSync) {
		t.Fatalf("incident 目录 fsync 失败必须返回 indeterminate 且保留 errDirSync: %v", err)
	}
	if dirSyncs != 1 {
		t.Fatalf("首次写入应只执行一次目录 fsync（注入失败）: got %d", dirSyncs)
	}
	rec := store.incidentCommits["dirsync-agent"]
	if rec.Pending == nil || !rec.Pending.IncidentDirSyncFailed {
		t.Fatalf("pending 必须显式标记 incident 目录同步失败: %+v", rec.Pending)
	}
	// rename 已成功：磁盘快照内容可读且 SHA-256 匹配 pending，但这不能证明目录项已持久化。
	disk, err := os.ReadFile(store.inc.path("dirsync-agent"))
	if err != nil {
		t.Fatalf("rename 后快照应可读: %v", err)
	}
	if incidentSnapshotHash(disk) != rec.Pending.IncidentSnapshotSHA256 {
		t.Fatal("测试前提：磁盘快照 SHA-256 应已匹配 pending")
	}
	raw, err := os.ReadFile(store.incidentCommitPath("dirsync-agent"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "\"incident_dir_sync_failed\": true") {
		t.Fatalf("pending 记录应持久化目录同步失败标记: %s", raw)
	}

	// 重试（与 Agent 重试/恢复路径一致）：即使 SHA-256 匹配，也必须重新完成 incident 目录同步。
	if err := store.Flush(); err != nil {
		t.Fatalf("重试应重新确认 incident 目录同步并成功: %v", err)
	}
	if dirSyncs != 2 {
		t.Fatalf("重试必须重新执行 incident 目录 fsync: got %d want 2", dirSyncs)
	}
	rec = store.incidentCommits["dirsync-agent"]
	if rec.Pending != nil || rec.EventCommitSeq != 1 || rec.IncidentSnapshotVersion != 1 || rec.HostSnapshotVersion != 1 {
		t.Fatalf("重试成功后提交记录应完成且无 pending: %+v", rec)
	}
	disk, err = os.ReadFile(store.inc.path("dirsync-agent"))
	if err != nil {
		t.Fatal(err)
	}
	if incidentSnapshotHash(disk) != rec.IncidentSnapshotSHA256 {
		t.Fatal("重试后磁盘快照摘要应与已提交记录一致")
	}
	host, _, ok := store.GetHost("dirsync-agent")
	if !ok || host.IncidentSnapshotVersion != 1 || host.HostSnapshotVersion != 1 {
		t.Fatalf("主机快照应与入侵快照配对提交: %+v", host)
	}
}

func TestIncidentCommitRepeatedDirSyncFailureKeepsPendingUntilConfirmed(t *testing.T) {
	dir := t.TempDir()
	store, err := NewAnomalyStore(dir, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	node := sampleIncident("dirsync-repeat-incident", model.StateOpen, now)
	node.AgentID = "dirsync-repeat-agent"
	report := &model.IncidentReport{
		AgentID: "dirsync-repeat-agent",
		SentAt:  now,
		Nodes:   []model.IntrusionNode{node},
	}
	dirSyncs := 0
	remainingFailures := 2
	store.inc.writeSnapshot = func(path string, data []byte) error {
		h := defaultPersistHooks()
		h.DirSync = func(d *os.File) error {
			dirSyncs++
			if remainingFailures > 0 {
				remainingFailures--
				return errors.New("injected incident dir fsync failure")
			}
			return dirSyncDefault(d)
		}
		return atomicWritePrivateWithHooks(path, data, h)
	}
	if _, err := store.ApplyIncidents(report); err == nil {
		t.Fatal("首次目录 fsync 失败不得成功")
	}
	if err := store.Flush(); err == nil || !errors.Is(err, errDirSync) {
		t.Fatalf("第二次目录 fsync 仍失败时重试不得成功: %v", err)
	}
	if dirSyncs != 2 {
		t.Fatalf("第二次重试也应重新执行目录 fsync: got %d", dirSyncs)
	}
	rec := store.incidentCommits["dirsync-repeat-agent"]
	if rec.Pending == nil {
		t.Fatal("目录同步未确认前不得清除 pending")
	}
	if err := store.Flush(); err != nil {
		t.Fatalf("目录 fsync 成功后重试应成功: %v", err)
	}
	if dirSyncs != 3 {
		t.Fatalf("成功重试应执行第三次目录 fsync: got %d", dirSyncs)
	}
	rec = store.incidentCommits["dirsync-repeat-agent"]
	if rec.Pending != nil || rec.EventCommitSeq != 1 {
		t.Fatalf("最终确认后应提交且无 pending: %+v", rec)
	}
}

func TestIncidentCommitTracksAgentBatchSequenceSeparatelyFromEventCommitSeq(t *testing.T) {
	dir := t.TempDir()
	store, err := NewAnomalyStore(dir, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	makeReport := func(seq uint64, instance string, count int) *model.IncidentReport {
		node := sampleIncident("seq-incident", model.StateOpen, now)
		node.AgentID = "seq-agent"
		node.Count = count
		return &model.IncidentReport{
			AgentID:         "seq-agent",
			SentAt:          now,
			Nodes:           []model.IntrusionNode{node},
			AgentInstanceID: instance,
			BatchSeq:        seq,
		}
	}

	var logBuf bytes.Buffer
	oldOut, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&logBuf)
	defer func() {
		log.SetOutput(oldOut)
		log.SetFlags(oldFlags)
	}()

	for i, seq := range []uint64{1, 2, 4} {
		if _, err := store.ApplyIncidents(makeReport(seq, "inst-a", i+1)); err != nil {
			t.Fatalf("apply seq=%d: %v", seq, err)
		}
	}
	rec := store.incidentCommits["seq-agent"]
	if rec.AgentSeq == nil {
		t.Fatal("提交记录应保存 Agent 批次序号状态")
	}
	if rec.AgentSeq.AgentInstanceID != "inst-a" || rec.AgentSeq.AgentBatchSeq != 4 ||
		rec.AgentSeq.LastConfirmedAgentBatchSeq != 4 || rec.AgentSeq.HighestContiguousAgentBatchSeq != 2 ||
		rec.AgentSeq.AgentSeqGapCount != 1 || rec.AgentSeq.LastAgentSeqGapFrom != 3 || rec.AgentSeq.LastAgentSeqGapTo != 3 {
		t.Fatalf("序号跳跃状态不正确: %+v", rec.AgentSeq)
	}
	if rec.EventCommitSeq != 3 {
		t.Fatalf("服务端提交序号应独立自增为 3: %d", rec.EventCommitSeq)
	}
	if rec.EventCommitSeq == rec.AgentSeq.AgentBatchSeq {
		t.Fatal("服务端提交序号不得与 Agent 批次序号混为一谈")
	}
	if !strings.Contains(logBuf.String(), "[server][INTEGRITY]") || !strings.Contains(logBuf.String(), "批次序号跳跃") {
		t.Fatalf("发现序号跳跃必须记录数据完整性告警: %s", logBuf.String())
	}
	// 重复上报同一批次（重试/补发）不得重复告警。
	before := logBuf.Len()
	if _, err := store.ApplyIncidents(makeReport(4, "inst-a", 4)); err != nil {
		t.Fatalf("重复批次应幂等成功: %v", err)
	}
	if logBuf.Len() != before {
		t.Fatalf("重复批次不应再次触发跳跃告警: %s", logBuf.String()[before:])
	}
	if store.incidentCommits["seq-agent"].AgentSeq.AgentSeqGapCount != 1 {
		t.Fatal("重复批次不得增加跳跃计数")
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewAnomalyStore(dir, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	rec = restarted.incidentCommits["seq-agent"]
	if rec.AgentSeq == nil || rec.AgentSeq.AgentInstanceID != "inst-a" ||
		rec.AgentSeq.LastConfirmedAgentBatchSeq != 4 || rec.AgentSeq.HighestContiguousAgentBatchSeq != 2 ||
		rec.AgentSeq.AgentSeqGapCount != 1 {
		t.Fatalf("重启后应保留 Agent 序号完整性状态: %+v", rec.AgentSeq)
	}

	// 新启动实例：重置连续序号空间，不跨实例比较，累计跳跃次数保留。
	if _, err := restarted.ApplyIncidents(makeReport(1, "inst-b", 5)); err != nil {
		t.Fatal(err)
	}
	rec = restarted.incidentCommits["seq-agent"]
	if rec.AgentSeq.AgentInstanceID != "inst-b" || rec.AgentSeq.LastConfirmedAgentBatchSeq != 1 ||
		rec.AgentSeq.HighestContiguousAgentBatchSeq != 1 || rec.AgentSeq.AgentSeqGapCount != 1 {
		t.Fatalf("新实例应重置连续序号空间: %+v", rec.AgentSeq)
	}

	// 旧 Agent 不带序号字段：不得改动已记录的序号状态。
	legacy := makeReport(0, "", 6)
	legacy.AgentInstanceID = ""
	legacy.BatchSeq = 0
	if _, err := restarted.ApplyIncidents(legacy); err != nil {
		t.Fatal(err)
	}
	rec = restarted.incidentCommits["seq-agent"]
	if rec.AgentSeq.AgentInstanceID != "inst-b" || rec.AgentSeq.LastConfirmedAgentBatchSeq != 1 {
		t.Fatalf("旧 Agent 不上报序号时不得修改序号状态: %+v", rec.AgentSeq)
	}
}
