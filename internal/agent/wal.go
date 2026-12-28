package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// eventWAL 高危事件可靠落盘 WAL。
// 高危事件在 audit 游标提交前必须先写入 WAL 并同步落盘；服务端 ACK 后才删除。
// 复用 spool 的结构化元数据、sha256 校验、fsync 与容量保护机制。
type eventWAL struct {
	mu       sync.Mutex
	dir      string
	ids      map[string]string // event_id -> 文件路径
	written  int64
	failed   int64
	acked    int64
	replayed int64
}

func newEventWAL(dir string) *eventWAL {
	return &eventWAL{dir: dir, ids: map[string]string{}}
}

func walEventID(ev model.BehaviorEvent) string {
	if ev.EventID != "" {
		return ev.EventID
	}
	// 无事件 ID 时生成稳定标识（规则 + 时间 + 目标 + 详情哈希）。
	return "wal-" + sha256Hex([]byte(fmt.Sprintf("%s|%d|%s|%s|%s",
		ev.Rule, ev.Time.UnixNano(), ev.Target, ev.Detail, ev.Severity)))[:32]
}

func (w *eventWAL) Write(ev model.BehaviorEvent) error {
	if w == nil {
		return fmt.Errorf("event WAL 未配置")
	}
	id := walEventID(ev)
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	meta := spoolMetadata{
		EventID:        id,
		Severity:       string(ev.Severity),
		EventType:      ev.Rule,
		CreatedAt:      ev.Time.UTC(),
		DeliveryStatus: "pending",
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, exists := w.ids[id]; exists {
		return nil // 幂等，避免重复落盘
	}
	path, err := spoolWriteMeta(w.dir, "wal-", meta, data, true, 0)
	if err != nil {
		w.failed++
		return err
	}
	w.ids[id] = path
	w.written++
	return nil
}

// Ack 在服务端确认上报后清理 WAL 中对应事件。
func (w *eventWAL) Ack(eventID string) {
	if w == nil || eventID == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if path, ok := w.ids[eventID]; ok {
		_ = os.Remove(path)
		delete(w.ids, eventID)
		w.acked++
	}
}

func (w *eventWAL) Has(eventID string) bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.ids[eventID]
	return ok
}

// Replay 启动恢复：扫描 WAL 中未 ACK 的高危事件，校验完整性并按 event_id 去重。
func (w *eventWAL) Replay() []model.BehaviorEvent {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return nil
	}
	var out []model.BehaviorEvent
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".tmp") {
			_ = os.Remove(filepath.Join(w.dir, name))
			continue
		}
		if !strings.HasPrefix(name, "wal-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		p := filepath.Join(w.dir, name)
		meta, payload, ok := spoolRead(p)
		if !ok {
			w.failed++
			_ = os.Remove(p)
			continue
		}
		var ev model.BehaviorEvent
		if err := json.Unmarshal(payload, &ev); err != nil {
			w.failed++
			_ = os.Remove(p)
			continue
		}
		id := meta.EventID
		if id == "" {
			id = walEventID(ev)
		}
		if _, exists := w.ids[id]; exists {
			continue // 防止重复上报
		}
		if ev.EventID == "" {
			ev.EventID = id
		}
		w.ids[id] = p
		out = append(out, ev)
		w.replayed++
	}
	return out
}

// Stats 返回 WAL 可靠性统计。
func (w *eventWAL) Stats() (pending int, written, failed, acked, replayed int64) {
	if w == nil {
		return 0, 0, 0, 0, 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.ids), w.written, w.failed, w.acked, w.replayed
}
