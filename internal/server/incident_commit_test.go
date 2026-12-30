package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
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

func TestNextAgentSequenceRangesFillOutOfOrder(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	mk := func(seq uint64) *model.IncidentReport {
		return &model.IncidentReport{AgentID: "a", SentAt: now, AgentInstanceID: "inst-r", BatchSeq: seq}
	}
	var st *incidentAgentSequence
	var gap bool

	st, gap = nextAgentSequence(st, mk(4), now)
	if !gap {
		t.Fatal("首个批次 4 应识别出缺口 1..3")
	}
	if st.HighestContiguousAgentBatchSeq != 0 || st.LastConfirmedAgentBatchSeq != 4 {
		t.Fatalf("收到 4 后最高连续应为 0、最大确认应为 4: %+v", st)
	}
	if len(st.ConfirmedRanges) != 1 || st.ConfirmedRanges[0] != (agentSeqRange{From: 4, To: 4}) {
		t.Fatalf("确认区间应只有 [4,4]: %+v", st.ConfirmedRanges)
	}
	if len(st.MissingRanges) != 1 || st.MissingRanges[0] != (agentSeqRange{From: 1, To: 3}) {
		t.Fatalf("缺失区间应为 [1,3]: %+v", st.MissingRanges)
	}
	if st.AgentSeqGapCount != 1 || st.LastAgentSeqGapFrom != 1 || st.LastAgentSeqGapTo != 3 || len(st.Gaps) != 1 {
		t.Fatalf("缺口记录不正确: %+v", st)
	}

	st, gap = nextAgentSequence(st, mk(2), now)
	if gap {
		t.Fatal("收到缺失范围内的批次 2 不应重复计为新缺口")
	}
	if st.HighestContiguousAgentBatchSeq != 0 {
		t.Fatalf("收到 2 后仍缺 1，最高连续应为 0: %+v", st)
	}
	if len(st.ConfirmedRanges) != 2 || st.ConfirmedRanges[0] != (agentSeqRange{From: 2, To: 2}) ||
		st.ConfirmedRanges[1] != (agentSeqRange{From: 4, To: 4}) {
		t.Fatalf("确认区间应为 [2,2],[4,4]: %+v", st.ConfirmedRanges)
	}
	if len(st.MissingRanges) != 2 || st.MissingRanges[0] != (agentSeqRange{From: 1, To: 1}) ||
		st.MissingRanges[1] != (agentSeqRange{From: 3, To: 3}) {
		t.Fatalf("缺失区间应为 [1,1],[3,3]: %+v", st.MissingRanges)
	}

	st, gap = nextAgentSequence(st, mk(3), now)
	if gap {
		t.Fatal("收到 3 不应重复计为新缺口")
	}
	if st.HighestContiguousAgentBatchSeq != 0 {
		t.Fatalf("收到 3 后仍缺 1，最高连续应为 0: %+v", st)
	}
	if len(st.ConfirmedRanges) != 1 || st.ConfirmedRanges[0] != (agentSeqRange{From: 2, To: 4}) {
		t.Fatalf("确认区间应合并为 [2,4]: %+v", st.ConfirmedRanges)
	}
	if len(st.MissingRanges) != 1 || st.MissingRanges[0] != (agentSeqRange{From: 1, To: 1}) {
		t.Fatalf("缺失区间应收缩为 [1,1]: %+v", st.MissingRanges)
	}

	// 收到 1 后补齐全部缺口：最高连续应推进到 4，缺失与缺口列表清空。
	st, gap = nextAgentSequence(st, mk(1), now)
	if gap {
		t.Fatal("补齐已有缺口不应计为新缺口")
	}
	if st.HighestContiguousAgentBatchSeq != 4 || st.LastConfirmedAgentBatchSeq != 4 {
		t.Fatalf("补齐后最高连续应为 4: %+v", st)
	}
	if len(st.ConfirmedRanges) != 1 || st.ConfirmedRanges[0] != (agentSeqRange{From: 1, To: 4}) {
		t.Fatalf("确认区间应合并为 [1,4]: %+v", st.ConfirmedRanges)
	}
	if len(st.MissingRanges) != 0 || len(st.Gaps) != 0 {
		t.Fatalf("补齐后缺失与缺口列表应清空: missing=%+v gaps=%+v", st.MissingRanges, st.Gaps)
	}
	if st.AgentSeqGapCount != 1 || st.AgentSeqGapFilledCount != 1 {
		t.Fatalf("缺口计数应保持 1 且补齐计数为 1: %+v", st)
	}

	// 重复批次幂等：不重复告警、不改变状态。
	before := *st
	st, gap = nextAgentSequence(st, mk(3), now)
	if gap || st.AgentSeqGapCount != before.AgentSeqGapCount || st.HighestContiguousAgentBatchSeq != before.HighestContiguousAgentBatchSeq {
		t.Fatalf("重复批次应幂等: %+v", st)
	}
	if len(st.ConfirmedRanges) != 1 || st.ConfirmedRanges[0] != (agentSeqRange{From: 1, To: 4}) {
		t.Fatalf("重复批次不得改变确认区间: %+v", st.ConfirmedRanges)
	}
}

func TestNextAgentSequenceMultipleGapsMergedAndCleared(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	mk := func(seq uint64) *model.IncidentReport {
		return &model.IncidentReport{AgentID: "a", SentAt: now, AgentInstanceID: "inst-g", BatchSeq: seq}
	}
	var st *incidentAgentSequence
	for _, seq := range []uint64{1, 4, 6} {
		st, _ = nextAgentSequence(st, mk(seq), now)
	}
	if len(st.MissingRanges) != 2 || st.MissingRanges[0] != (agentSeqRange{From: 2, To: 3}) ||
		st.MissingRanges[1] != (agentSeqRange{From: 5, To: 5}) {
		t.Fatalf("应记录两个独立缺口 [2,3],[5,5]: %+v", st.MissingRanges)
	}
	if len(st.Gaps) != 2 || st.AgentSeqGapCount != 2 || st.HighestContiguousAgentBatchSeq != 1 {
		t.Fatalf("缺口列表/计数/最高连续不正确: %+v", st)
	}
	st, gap := nextAgentSequence(st, mk(5), now)
	if gap {
		t.Fatal("补齐 5 不应计为新缺口")
	}
	if len(st.MissingRanges) != 1 || st.MissingRanges[0] != (agentSeqRange{From: 2, To: 3}) || len(st.Gaps) != 1 {
		t.Fatalf("补齐 5 后只应剩 [2,3]: missing=%+v gaps=%+v", st.MissingRanges, st.Gaps)
	}
	if st.AgentSeqGapFilledCount != 1 || st.HighestContiguousAgentBatchSeq != 1 {
		t.Fatalf("补齐一个缺口后计数/连续序号不正确: %+v", st)
	}
	st, _ = nextAgentSequence(st, mk(2), now)
	if len(st.MissingRanges) != 1 || st.MissingRanges[0] != (agentSeqRange{From: 3, To: 3}) {
		t.Fatalf("收到 2 后缺口应收缩为 [3,3]: %+v", st.MissingRanges)
	}
	st, _ = nextAgentSequence(st, mk(3), now)
	if len(st.MissingRanges) != 0 || len(st.Gaps) != 0 || st.HighestContiguousAgentBatchSeq != 6 {
		t.Fatalf("全部补齐后应连续到 6 且无缺口: %+v", st)
	}
	if st.AgentSeqGapCount != 2 || st.AgentSeqGapFilledCount != 2 {
		t.Fatalf("缺口计数应为 2、补齐计数应为 2: %+v", st)
	}
}

func TestNextAgentSequenceMultipleInstancesLateBatchDoesNotOverrideCurrent(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	mk := func(inst string, seq uint64) *model.IncidentReport {
		return &model.IncidentReport{AgentID: "a", SentAt: now, AgentInstanceID: inst, BatchSeq: seq}
	}
	var st *incidentAgentSequence
	// 旧实例 inst-a 收到 1、3（缺 2）。
	st, _ = nextAgentSequence(st, mk("inst-a", 1), now)
	st, _ = nextAgentSequence(st, mk("inst-a", 3), now)
	if st.AgentInstanceID != "inst-a" || st.HighestContiguousAgentBatchSeq != 1 || len(st.MissingRanges) != 1 {
		t.Fatalf("inst-a 状态不正确: %+v", st)
	}
	// 新实例 inst-b 开始上报并成为当前实例。
	st, _ = nextAgentSequence(st, mk("inst-b", 1), now)
	st, _ = nextAgentSequence(st, mk("inst-b", 2), now)
	if st.AgentInstanceID != "inst-b" || st.HighestContiguousAgentBatchSeq != 2 || len(st.MissingRanges) != 0 {
		t.Fatalf("inst-b 应成为当前实例且连续到 2: %+v", st)
	}
	// 旧实例 inst-a 的迟到批次 2：只补齐 inst-a 自己的缺口，不覆盖当前 inst-b 摘要。
	st, gap := nextAgentSequence(st, mk("inst-a", 2), now)
	if gap {
		t.Fatal("旧实例迟到补齐不应计为新缺口")
	}
	if st.AgentInstanceID != "inst-b" || st.AgentBatchSeq != 2 || st.LastConfirmedAgentBatchSeq != 2 ||
		st.HighestContiguousAgentBatchSeq != 2 || len(st.MissingRanges) != 0 {
		t.Fatalf("旧实例迟到批次不得覆盖当前实例状态: %+v", st)
	}
	old := st.Instances["inst-a"]
	if old == nil || old.HighestContiguous != 3 || old.LastConfirmed != 3 || len(old.Missing) != 0 {
		t.Fatalf("旧实例自身状态应被补齐为连续 3: %+v", old)
	}
	// 当前实例 inst-b 继续上报 4：缺 3，状态独立推进，不影响 inst-a。
	st, _ = nextAgentSequence(st, mk("inst-b", 4), now)
	if st.AgentInstanceID != "inst-b" || st.HighestContiguousAgentBatchSeq != 2 ||
		len(st.MissingRanges) != 1 || st.MissingRanges[0] != (agentSeqRange{From: 3, To: 3}) {
		t.Fatalf("inst-b 收到 4 后应缺 3: %+v", st)
	}
	if st.Instances["inst-a"].HighestContiguous != 3 {
		t.Fatalf("inst-b 更新不得影响 inst-a 状态: %+v", st.Instances["inst-a"])
	}
	if len(st.Gaps) != 1 || st.Gaps[0].InstanceID != "inst-b" || st.Gaps[0].From != 3 || st.Gaps[0].To != 3 {
		t.Fatalf("缺口列表应只包含当前实例 inst-b 的缺口: %+v", st.Gaps)
	}
}

func TestIncidentCommitPersistsMultipleAgentInstanceStates(t *testing.T) {
	dir := t.TempDir()
	store, err := NewAnomalyStore(dir, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	mk := func(inst string, seq uint64, count int) *model.IncidentReport {
		node := sampleIncident("multi-inst-incident", model.StateOpen, now)
		node.AgentID = "multi-inst-agent"
		node.Count = count
		return &model.IncidentReport{
			AgentID: "multi-inst-agent", SentAt: now, Nodes: []model.IntrusionNode{node},
			AgentInstanceID: inst, BatchSeq: seq,
		}
	}
	for i, seq := range []uint64{4, 2, 3} {
		if _, err := store.ApplyIncidents(mk("inst-a", seq, i+1)); err != nil {
			t.Fatalf("apply inst-a seq=%d: %v", seq, err)
		}
	}
	rec := store.incidentCommits["multi-inst-agent"]
	if rec.AgentSeq == nil || rec.AgentSeq.HighestContiguousAgentBatchSeq != 0 ||
		len(rec.AgentSeq.MissingRanges) != 1 || rec.AgentSeq.MissingRanges[0] != (agentSeqRange{From: 1, To: 1}) {
		t.Fatalf("inst-a 4,2,3 后应只缺 1 且最高连续为 0: %+v", rec.AgentSeq)
	}
	if _, err := store.ApplyIncidents(mk("inst-b", 1, 4)); err != nil {
		t.Fatal(err)
	}
	// 旧实例 inst-a 的迟到批次 1。
	if _, err := store.ApplyIncidents(mk("inst-a", 1, 5)); err != nil {
		t.Fatal(err)
	}
	rec = store.incidentCommits["multi-inst-agent"]
	if rec.AgentSeq.AgentInstanceID != "inst-b" || rec.AgentSeq.HighestContiguousAgentBatchSeq != 1 {
		t.Fatalf("旧实例迟到批次不得覆盖当前实例摘要: %+v", rec.AgentSeq)
	}
	if st := rec.AgentSeq.Instances["inst-a"]; st == nil || st.HighestContiguous != 4 || st.LastConfirmed != 4 {
		t.Fatalf("inst-a 应补齐为连续 4: %+v", st)
	}
	if st := rec.AgentSeq.Instances["inst-b"]; st == nil || st.HighestContiguous != 1 {
		t.Fatalf("inst-b 状态应保留: %+v", st)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewAnomalyStore(dir, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	rec = restarted.incidentCommits["multi-inst-agent"]
	if rec.AgentSeq == nil || rec.AgentSeq.AgentInstanceID != "inst-b" ||
		rec.AgentSeq.Instances["inst-a"] == nil || rec.AgentSeq.Instances["inst-a"].HighestContiguous != 4 ||
		rec.AgentSeq.Instances["inst-b"] == nil || rec.AgentSeq.Instances["inst-b"].HighestContiguous != 1 {
		t.Fatalf("重启后应保留多个实例的序号状态: %+v", rec.AgentSeq)
	}
	// 重启后旧实例 inst-a 再迟到 5：仍只更新 inst-a。
	if _, err := restarted.ApplyIncidents(mk("inst-a", 5, 6)); err != nil {
		t.Fatal(err)
	}
	rec = restarted.incidentCommits["multi-inst-agent"]
	if rec.AgentSeq.AgentInstanceID != "inst-b" || rec.AgentSeq.Instances["inst-a"].HighestContiguous != 5 {
		t.Fatalf("重启后旧实例迟到批次仍不得覆盖当前实例: %+v", rec.AgentSeq)
	}
}

func TestSeqRangeOverflowBoundaryAtMaxUint64(t *testing.T) {
	const maxU = ^uint64(0)
	// normalizeSeqRanges 在 To==MaxUint64 时不得因 To+1 溢出而无法合并相邻区间。
	rs := normalizeSeqRanges([]agentSeqRange{{From: maxU, To: maxU}, {From: maxU - 2, To: maxU - 2}, {From: maxU - 1, To: maxU - 1}})
	if len(rs) != 1 || rs[0] != (agentSeqRange{From: maxU - 2, To: maxU}) {
		t.Fatalf("MaxUint64 边界区间合并错误: %+v", rs)
	}
	// 已确认覆盖到 MaxUint64 时缺失区间计算不得回绕产生 From=0 的非法区间。
	missing := computeMissingSeqRanges([]agentSeqRange{{From: 1, To: maxU - 1}, {From: maxU, To: maxU}}, maxU)
	if len(missing) != 0 {
		t.Fatalf("完整覆盖到 MaxUint64 时不应有缺失区间: %+v", missing)
	}
	missing = computeMissingSeqRanges([]agentSeqRange{{From: 1, To: maxU}}, maxU)
	if len(missing) != 0 {
		t.Fatalf("单区间覆盖到 MaxUint64 时不应有缺失区间: %+v", missing)
	}
	// nextAgentSequence 在最大序号边界不得因 prevMax+1 溢出误报缺口。
	now := time.Now().Truncate(time.Second)
	mk := func(seq uint64) *model.IncidentReport {
		return &model.IncidentReport{AgentID: "a", SentAt: now, AgentInstanceID: "inst-max", BatchSeq: seq}
	}
	st, gap := nextAgentSequence(nil, mk(maxU), now)
	if !gap || len(st.MissingRanges) != 1 || st.MissingRanges[0] != (agentSeqRange{From: 1, To: maxU - 1}) {
		t.Fatalf("首个批次为 MaxUint64 时应缺 1..MaxUint64-1: gap=%v missing=%+v", gap, st.MissingRanges)
	}
	before := st.AgentSeqGapCount
	st, gap = nextAgentSequence(st, mk(maxU), now)
	if gap || st.AgentSeqGapCount != before {
		t.Fatalf("重复 MaxUint64 批次不应计为新缺口: gap=%v %+v", gap, st)
	}
	// 当前最大序号为 MaxUint64 时再来任意批次都只能是重复，不得产生 From=0 的缺口。
	if st.LastConfirmedAgentBatchSeq != maxU {
		t.Fatalf("最大确认序号应为 MaxUint64: %d", st.LastConfirmedAgentBatchSeq)
	}
}

func TestNextAgentSequenceRangeLimitMarksTrackingDegraded(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	mk := func(seq uint64) *model.IncidentReport {
		return &model.IncidentReport{AgentID: "a", SentAt: now, AgentInstanceID: "inst-limit", BatchSeq: seq}
	}
	var st *incidentAgentSequence
	st, _ = nextAgentSequence(st, mk(1), now)
	// 持续发送不相邻的偶数批次，使确认区间数超过 maxSeqRangesPerInstance。
	for i := 1; i <= maxSeqRangesPerInstance+10; i++ {
		st, _ = nextAgentSequence(st, mk(uint64(2*i)), now)
	}
	cur := st.Instances["inst-limit"]
	if cur == nil {
		t.Fatal("缺少实例状态")
	}
	if !cur.TrackingDegraded || !st.TrackingDegraded {
		t.Fatalf("区间数超限应标记 tracking_degraded: inst=%+v top=%+v", cur, st)
	}
	switch cur.TrackingDegradedReason {
	case "confirmed_ranges_limit_exceeded", "missing_ranges_limit_exceeded", "seq_gaps_limit_exceeded":
	default:
		t.Fatalf("降级原因不正确: %q", cur.TrackingDegradedReason)
	}
	if cur.TrackingDegradedEvents == 0 || cur.TrackingDroppedRanges == 0 {
		t.Fatalf("应记录降级触发次数与丢弃区间数: events=%d dropped=%d", cur.TrackingDegradedEvents, cur.TrackingDroppedRanges)
	}
	if len(cur.Confirmed) > maxSeqRangesPerInstance || len(cur.Missing) > maxSeqRangesPerInstance {
		t.Fatalf("区间数量必须受上限约束: confirmed=%d missing=%d", len(cur.Confirmed), len(cur.Missing))
	}
	if st.LastConfirmedAgentBatchSeq != uint64(2*(maxSeqRangesPerInstance+10)) {
		t.Fatalf("最大确认序号应保持最新值: %d", st.LastConfirmedAgentBatchSeq)
	}
	// 批次 1、2 连续，3 缺失，因此最高连续序号应为 2。
	if st.HighestContiguousAgentBatchSeq != 2 {
		t.Fatalf("最高连续序号不应因降级被误判: %d", st.HighestContiguousAgentBatchSeq)
	}
}

func TestNextAgentSequenceGapLimitKeepsExistingGapsAndMarksDegraded(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	mk := func(seq uint64) *model.IncidentReport {
		return &model.IncidentReport{AgentID: "a", SentAt: now, AgentInstanceID: "inst-gaps", BatchSeq: seq}
	}
	var st *incidentAgentSequence
	// 每次跳过 1 个序号，持续制造新缺口，超过每实例缺口上限。
	for i := 0; i <= maxSeqGapsPerInstance+5; i++ {
		st, _ = nextAgentSequence(st, mk(uint64(2*i+1)), now)
	}
	cur := st.Instances["inst-gaps"]
	if cur == nil {
		t.Fatal("缺少实例状态")
	}
	if !cur.TrackingDegraded || cur.TrackingDroppedGaps == 0 {
		t.Fatalf("缺口数超限应标记 tracking_degraded 并计入丢弃缺口: %+v", cur)
	}
	// 既有未补齐缺口不得被静默删除：缺口列表受上限约束且首条缺口仍保留。
	instGaps := 0
	for _, g := range st.Gaps {
		if g.InstanceID == "inst-gaps" {
			instGaps++
		}
	}
	if instGaps > maxSeqGapsPerInstance || len(st.Gaps) > maxSeqGapsTotal {
		t.Fatalf("缺口记录必须受上限约束: inst=%d total=%d", instGaps, len(st.Gaps))
	}
	if instGaps == 0 || st.Gaps[0] != (agentSeqGap{InstanceID: "inst-gaps", From: 2, To: 2, DetectedAt: now}) {
		t.Fatalf("既有未补齐缺口应保留（首条应为 2..2）: %+v", st.Gaps[:min(len(st.Gaps), 2)])
	}
	if cur.TrackingDegradedReason == "" {
		t.Fatal("降级原因不得为空")
	}
}

func TestIncidentCommitWritesAuditOnTrackingDegraded(t *testing.T) {
	dir := t.TempDir()
	audit, err := NewAuditLog(filepath.Join(dir, "security-audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewAnomalyStore(filepath.Join(dir, "data"), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.SetAuditLog(audit)
	now := time.Now().Truncate(time.Second)
	mk := func(seq uint64) *model.IncidentReport {
		node := sampleIncident("seq-degrade", model.StateOpen, now)
		node.AgentID = "degrade-agent"
		node.Count = int(seq)
		return &model.IncidentReport{
			AgentID: "degrade-agent", SentAt: now, Nodes: []model.IntrusionNode{node},
			AgentInstanceID: "inst-degrade", BatchSeq: seq,
		}
	}
	if _, err := store.ApplyIncidents(mk(1)); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= maxSeqRangesPerInstance+2; i++ {
		if _, err := store.ApplyIncidents(mk(uint64(2 * i))); err != nil {
			t.Fatal(err)
		}
	}
	rec := store.incidentCommits["degrade-agent"]
	if rec.AgentSeq == nil || !rec.AgentSeq.TrackingDegraded {
		t.Fatalf("超限后提交记录应标记 tracking_degraded: %+v", rec.AgentSeq)
	}
	events := audit.List(50, "integrity.tracking_degraded", "")
	if len(events) == 0 {
		t.Fatal("超限后应写入 tracking_degraded 安全审计记录")
	}
	for _, ev := range events {
		if ev.Target != "degrade-agent" || ev.Reason == "" || ev.Result != "degraded" {
			t.Fatalf("安全审计记录内容不正确: %+v", ev)
		}
	}
	// 降级状态持续期间不重复追加审计（仅首次降级或降级原因变化时记录）。
	before := len(audit.List(100, "integrity.tracking_degraded", ""))
	if _, err := store.ApplyIncidents(mk(uint64(2 * (maxSeqRangesPerInstance + 3)))); err != nil {
		t.Fatal(err)
	}
	after := len(audit.List(100, "integrity.tracking_degraded", ""))
	if after != before {
		t.Fatalf("降级原因未变化时不应重复写审计: before=%d after=%d", before, after)
	}
}

func TestEvictedInstanceArchivedAndGapEvidencePreserved(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	clock := base
	mk := func(inst string, seq uint64) *model.IncidentReport {
		clock = clock.Add(time.Second)
		return &model.IncidentReport{AgentID: "a", SentAt: clock, AgentInstanceID: inst, BatchSeq: seq}
	}
	var st *incidentAgentSequence
	// 旧实例 inst-old 出现批次缺口（缺 2）。
	st, _ = nextAgentSequence(st, mk("inst-old", 1), clock)
	st, _ = nextAgentSequence(st, mk("inst-old", 3), clock)
	if len(st.Gaps) != 1 || st.Gaps[0].InstanceID != "inst-old" || st.Gaps[0].From != 2 || st.Gaps[0].To != 2 {
		t.Fatalf("应记录 inst-old 的缺口 2..2: %+v", st.Gaps)
	}
	// 超过 maxTrackedAgentInstances 个实例，淘汰最久未活跃的 inst-old。
	for i := 1; i <= maxTrackedAgentInstances; i++ {
		st, _ = nextAgentSequence(st, mk(fmt.Sprintf("inst-%d", i), 1), clock)
	}
	if _, ok := st.Instances["inst-old"]; ok {
		t.Fatal("inst-old 应已被淘汰出活动实例")
	}
	idx := findArchivedInstance(st.ArchivedInstances, "inst-old")
	if idx < 0 {
		t.Fatalf("淘汰实例必须归档保留完整性摘要: %+v", st.ArchivedInstances)
	}
	a := st.ArchivedInstances[idx]
	if a.InstanceID != "inst-old" || a.LastConfirmed != 3 || a.HighestContiguous != 1 ||
		len(a.UnresolvedGaps) != 1 || a.UnresolvedGaps[0].From != 2 || a.UnresolvedGaps[0].To != 2 ||
		a.FirstSeenAt.IsZero() || a.EvictedAt.IsZero() || a.EvictReason == "" {
		t.Fatalf("归档摘要字段不完整: %+v", a)
	}
	if st.EvictedInstanceCount == 0 || st.LastEvictedInstanceID == "" {
		t.Fatalf("应记录实例淘汰事件: %+v", st)
	}
	// 未补齐缺口证据不得随淘汰删除。
	foundGap := false
	for _, g := range st.Gaps {
		if g.InstanceID == "inst-old" && g.From == 2 && g.To == 2 {
			foundGap = true
		}
	}
	if !foundGap {
		t.Fatalf("淘汰实例后未补齐缺口必须保留: %+v", st.Gaps)
	}
}

func TestArchivedInstanceReappearanceDoesNotOverrideCurrent(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	clock := base
	mk := func(inst string, seq uint64) *model.IncidentReport {
		clock = clock.Add(time.Second)
		return &model.IncidentReport{AgentID: "a", SentAt: clock, AgentInstanceID: inst, BatchSeq: seq}
	}
	var st *incidentAgentSequence
	st, _ = nextAgentSequence(st, mk("inst-old", 1), clock)
	st, _ = nextAgentSequence(st, mk("inst-old", 3), clock)
	for i := 1; i <= maxTrackedAgentInstances; i++ {
		st, _ = nextAgentSequence(st, mk(fmt.Sprintf("inst-%d", i), 1), clock)
	}
	if findArchivedInstance(st.ArchivedInstances, "inst-old") < 0 {
		t.Fatal("前置条件失败：inst-old 应已归档")
	}
	if st.AgentInstanceID != fmt.Sprintf("inst-%d", maxTrackedAgentInstances) {
		t.Fatalf("当前实例应为最后一个新实例: %s", st.AgentInstanceID)
	}
	beforeRestored := st.RestoredInstanceCount
	// 已归档实例的迟到批次重新出现：识别为历史实例恢复，不得覆盖当前实例摘要。
	st, _ = nextAgentSequence(st, mk("inst-old", 2), clock)
	if st.AgentInstanceID != fmt.Sprintf("inst-%d", maxTrackedAgentInstances) ||
		st.LastConfirmedAgentBatchSeq != 1 || st.HighestContiguousAgentBatchSeq != 1 {
		t.Fatalf("归档实例恢复不得覆盖当前实例摘要: %+v", st)
	}
	if st.RestoredInstanceCount != beforeRestored+1 || st.LastRestoredInstanceID != "inst-old" {
		t.Fatalf("应记录归档实例恢复事件: %+v", st)
	}
	if findArchivedInstance(st.ArchivedInstances, "inst-old") >= 0 {
		t.Fatal("恢复后应从归档列表移除")
	}
	old := st.Instances["inst-old"]
	if old == nil || old.LastConfirmed != 3 || old.HighestContiguous != 3 || len(old.Missing) != 0 {
		t.Fatalf("恢复实例应补齐为连续 3: %+v", old)
	}
	foundGap := false
	for _, g := range st.Gaps {
		if g.InstanceID == "inst-old" {
			foundGap = true
		}
	}
	if foundGap {
		t.Fatalf("恢复并补齐后缺口应清除: %+v", st.Gaps)
	}
}

func TestIncidentCommitAuditsInstanceSwitchRestoreAndEviction(t *testing.T) {
	dir := t.TempDir()
	audit, err := NewAuditLog(filepath.Join(dir, "security-audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewAnomalyStore(filepath.Join(dir, "data"), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.SetAuditLog(audit)
	now := time.Now().Truncate(time.Second)
	seqCounter := 0
	mk := func(inst string, seq uint64) *model.IncidentReport {
		seqCounter++
		ts := now.Add(time.Duration(seqCounter) * time.Second)
		node := sampleIncident("seq-audit-node", model.StateOpen, ts)
		node.AgentID = "audit-seq-agent"
		node.Count = seqCounter
		return &model.IncidentReport{
			AgentID: "audit-seq-agent", SentAt: ts, Nodes: []model.IntrusionNode{node},
			AgentInstanceID: inst, BatchSeq: seq,
		}
	}
	if _, err := store.ApplyIncidents(mk("inst-old", 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyIncidents(mk("inst-old", 3)); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= maxTrackedAgentInstances; i++ {
		if _, err := store.ApplyIncidents(mk(fmt.Sprintf("inst-%d", i), 1)); err != nil {
			t.Fatal(err)
		}
	}
	// 归档实例迟到补齐 2。
	if _, err := store.ApplyIncidents(mk("inst-old", 2)); err != nil {
		t.Fatal(err)
	}
	rec := store.incidentCommits["audit-seq-agent"]
	if rec.AgentSeq == nil || rec.AgentSeq.EvictedInstanceCount == 0 || rec.AgentSeq.RestoredInstanceCount == 0 ||
		rec.AgentSeq.InstanceSwitchCount == 0 {
		t.Fatalf("应记录淘汰/恢复/切换计数: %+v", rec.AgentSeq)
	}
	for _, action := range []string{"integrity.instance_switch", "integrity.instance_restored", "integrity.instance_evicted"} {
		events := audit.List(100, action, "")
		if len(events) == 0 {
			t.Fatalf("缺少安全审计记录: %s", action)
		}
	}
	// 当前实例摘要仍是最后新建实例，不被归档恢复覆盖。
	if rec.AgentSeq.AgentInstanceID != fmt.Sprintf("inst-%d", maxTrackedAgentInstances) {
		t.Fatalf("当前实例被错误覆盖: %s", rec.AgentSeq.AgentInstanceID)
	}
	// 持久化后重启仍保留归档证据与未补齐缺口（若有）。
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewAnomalyStore(filepath.Join(dir, "data"), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	rec2 := restarted.incidentCommits["audit-seq-agent"]
	if rec2.AgentSeq == nil || rec2.AgentSeq.EvictedInstanceCount == 0 || rec2.AgentSeq.RestoredInstanceCount == 0 {
		t.Fatalf("重启后应保留归档/恢复记录: %+v", rec2.AgentSeq)
	}
}

func TestArchiveDigestDetectsTamperingAndStoreRefusesLoad(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	a := agentInstanceArchive{
		InstanceID: "inst-digest", LastConfirmed: 5, HighestContiguous: 2,
		MissingRanges:  []agentSeqRange{{From: 3, To: 4}},
		UnresolvedGaps: []agentSeqGap{{InstanceID: "inst-digest", From: 3, To: 4, DetectedAt: now}},
		FirstSeenAt:    now, LastSeenAt: now, EvictedAt: now,
		EvictReason: "max_tracked_instances_exceeded",
	}
	sealArchive(&a)
	if a.ArchiveDigest == "" || verifyArchiveDigest(a) != nil {
		t.Fatalf("写入摘要后应校验通过: %q %v", a.ArchiveDigest, verifyArchiveDigest(a))
	}
	tampered := a
	tampered.LastConfirmed = 99
	if err := verifyArchiveDigest(tampered); err == nil {
		t.Fatal("篡改归档字段后摘要校验必须失败")
	}
	legacy := a
	legacy.ArchiveDigest = ""
	if err := verifyArchiveDigest(legacy); err != nil {
		t.Fatalf("旧记录空摘要应兼容: %v", err)
	}

	// 端到端：归档写入提交记录后篡改文件，服务端重启加载必须 fail-closed。
	dir := t.TempDir()
	store, err := NewAnomalyStore(filepath.Join(dir, "data"), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().Truncate(time.Second)
	counter := 0
	mk := func(inst string, seq uint64) *model.IncidentReport {
		counter++
		ts := base.Add(time.Duration(counter) * time.Second)
		node := sampleIncident("seq-digest-node", model.StateOpen, ts)
		node.AgentID = "digest-agent"
		node.Count = counter
		return &model.IncidentReport{
			AgentID: "digest-agent", SentAt: ts, Nodes: []model.IntrusionNode{node},
			AgentInstanceID: inst, BatchSeq: seq,
		}
	}
	if _, err := store.ApplyIncidents(mk("inst-old", 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyIncidents(mk("inst-old", 3)); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= maxTrackedAgentInstances; i++ {
		if _, err := store.ApplyIncidents(mk(fmt.Sprintf("inst-%d", i), 1)); err != nil {
			t.Fatal(err)
		}
	}
	rec := store.incidentCommits["digest-agent"]
	if rec.AgentSeq == nil || len(rec.AgentSeq.ArchivedInstances) == 0 || rec.AgentSeq.ArchivedInstances[0].ArchiveDigest == "" {
		t.Fatalf("归档记录应带摘要: %+v", rec.AgentSeq)
	}
	path := store.incidentCommitPath("digest-agent")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	seqObj, _ := raw["agent_seq"].(map[string]any)
	archives, _ := seqObj["archived_instances"].([]any)
	if len(archives) == 0 {
		t.Fatal("缺少 archived_instances")
	}
	first, _ := archives[0].(map[string]any)
	first["last_confirmed_agent_batch_seq"] = float64(999)
	tamperedData, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, tamperedData, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAnomalyStore(filepath.Join(dir, "data"), time.Minute); err == nil {
		t.Fatal("归档摘要不匹配时服务端加载必须失败拒绝启动")
	}
}
