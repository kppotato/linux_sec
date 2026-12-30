package server

import (
	"encoding/json"
	"errors"
	"os"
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
