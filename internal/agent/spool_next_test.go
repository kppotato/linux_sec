package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestSpoolStructuredMetadataAndIntegrity(t *testing.T) {
	dir := t.TempDir()
	payload := []byte(`{"event_id":"evt-1","severity":"high","title":"test"}`)
	meta := spoolMetadata{
		EventID:        "evt-1",
		Severity:       "high",
		EventType:      "process_exec",
		CreatedAt:      time.Now().UTC(),
		DeliveryStatus: "pending",
	}
	path, err := spoolWriteMeta(dir, "anomaly-", meta, payload, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, data, ok := spoolRead(path)
	if !ok || string(data) != string(payload) {
		t.Fatalf("应完整还原 payload: ok=%v data=%s", ok, data)
	}
	if got.EventID != "evt-1" || got.Severity != "high" || got.EventType != "process_exec" || got.DeliveryStatus != "pending" || got.PayloadHash == "" {
		t.Fatalf("元数据不完整: %+v", got)
	}
	// 篡改 payload 后应校验失败（不重复上报损坏内容）。
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var env spoolEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	env.Payload = json.RawMessage(`{"event_id":"evt-1","severity":"high","title":"tampered"}`)
	tampered, _ := json.Marshal(env)
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := spoolRead(path); ok {
		t.Fatalf("payload_hash 不匹配应判定损坏")
	}
}

func TestSpoolRecoveryUsesMetadataSeverityNotFilename(t *testing.T) {
	dir := t.TempDir()
	limit := int64(12 << 10)
	// 文件名是 anomaly-（普通），但元数据声明 critical → 应作为高危优先保留。
	highPayload := []byte(strings.Repeat("h", 8<<10))
	if _, err := spoolWriteMeta(dir, "anomaly-", spoolMetadata{
		EventID: "crit-1", Severity: "critical", EventType: "process_exec",
	}, highPayload, true, limit); err != nil {
		t.Fatal(err)
	}
	// 再写入普通事件，容量不足时应淘汰普通文件而不是高危文件。
	normalPayload := []byte(strings.Repeat("n", 8<<10))
	if _, err := spoolWriteMeta(dir, "anomaly-", spoolMetadata{
		EventID: "low-1", Severity: "low", EventType: "report",
	}, normalPayload, false, limit); err == nil {
		t.Fatalf("普通事件容量不足时应拒绝，且不得淘汰高危事件")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	foundHigh := false
	for _, e := range entries {
		meta, _, ok := spoolRead(filepath.Join(dir, e.Name()))
		if ok && meta.EventID == "crit-1" {
			foundHigh = true
		}
	}
	if !foundHigh {
		t.Fatalf("应按元数据真实等级保留 critical 事件，而非依据文件名前缀淘汰")
	}
}

func TestSpoolCleansTmpOnStartup(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, "anomaly-123.tmp")
	if err := os.WriteFile(tmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := spoolWrite(dir, "anomaly-", []byte(`{"a":1}`), false, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatalf("启动恢复应清理崩溃遗留的 .tmp 文件")
	}
}

func TestEventWALReplayAndAck(t *testing.T) {
	dir := t.TempDir()
	w := newEventWAL(dir)
	ev := model.BehaviorEvent{
		EventID:  "wal-evt-1",
		Time:     time.Now().UTC(),
		Rule:     "BEH-001",
		Severity: model.Critical,
		Title:    "高危事件",
	}
	if err := w.Write(ev); err != nil {
		t.Fatal(err)
	}
	// 重复 Write 不产生重复文件。
	if err := w.Write(ev); err != nil {
		t.Fatal(err)
	}
	// 模拟 Agent 重启后从磁盘恢复未 ACK 事件。
	w = newEventWAL(dir)
	replayed := w.Replay()
	if len(replayed) != 1 || replayed[0].EventID != "wal-evt-1" {
		t.Fatalf("WAL 恢复应去重: %+v", replayed)
	}
	pending, written, _, _, replayedCount := w.Stats()
	if pending != 1 || replayedCount != 1 {
		t.Fatalf("WAL 恢复统计不正确: pending=%d written=%d replayed=%d", pending, written, replayedCount)
	}
	w.Ack("wal-evt-1")
	pending, _, _, acked, _ := w.Stats()
	if pending != 0 || acked != 1 {
		t.Fatalf("ACK 后应删除 WAL: pending=%d acked=%d", pending, acked)
	}
}
