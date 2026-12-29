package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// WAL 独立容量上限与单文件上限：与普通 spool 分开管理，避免普通异常报告挤占高危事件空间。
const (
	defaultWALMaxBytes int64 = 64 << 20
	walMaxFileBytes    int64 = 256 << 10
)

var errWALFull = errors.New("高危事件 WAL 已达独立容量上限")

// walEntry WAL 索引项（只保留元数据，payload 在分页读取时按需从磁盘加载）。
type walEntry struct {
	id        string
	path      string
	size      int64
	createdAt time.Time
	loaded    bool // 是否已读取并上报过（用于 replayed 统计）
}

// WALBacklog WAL 积压/容量/健康指标。
type WALBacklog struct {
	Pending         int
	MaxPending      int
	Bytes           int64
	MaxBytes        int64
	CapacityPercent float64
	NearFull        bool
	Oldest          time.Duration
	ReadFailed      int64
	Corrupted       int64
	WriteFailed     int64
}

// walNearFullPercent WAL 磁盘占用达到该百分比时发出容量预警（不删除任何已落盘高危证据）。
const walNearFullPercent = 80.0

// eventWAL 高危事件可靠落盘 WAL（追加式文件索引，非全量扫描目录）。
// 高危事件在 audit 游标提交前必须先写入 WAL 并同步落盘；服务端 ACK 后才删除。
// WAL 是高危事件的权威待发送队列：内存队列只是缓存，每次 Drain 后按顺序从 WAL 分页补充。
type eventWAL struct {
	mu          sync.Mutex
	dir         string
	maxBytes    int64
	entries     map[string]*walEntry // event_id -> 索引项
	order       []string             // 写入/恢复顺序（FIFO）；已 ACK 的条目惰性跳过
	bytes       int64
	written     int64
	failed      int64
	writeFailed int64
	readFailed  int64
	corrupted   int64
	acked       int64
	replayed    int64
	maxPending  int
	indexed     bool
	seq         uint64
}

func newEventWAL(dir string) *eventWAL {
	return newEventWALWithLimit(dir, defaultWALMaxBytes)
}

func newEventWALWithLimit(dir string, maxBytes int64) *eventWAL {
	if maxBytes <= 0 {
		maxBytes = defaultWALMaxBytes
	}
	return &eventWAL{
		dir:      dir,
		maxBytes: maxBytes,
		entries:  map[string]*walEntry{},
	}
}

func walEventID(ev model.BehaviorEvent) string {
	if ev.EventID != "" {
		return ev.EventID
	}
	// 无事件 ID 时生成稳定标识（规则 + 时间 + 目标 + 详情哈希）。
	return "wal-" + sha256Hex([]byte(fmt.Sprintf("%s|%d|%s|%s|%s",
		ev.Rule, ev.Time.UnixNano(), ev.Target, ev.Detail, ev.Severity)))[:32]
}

// ensureIndexLocked 首次访问时扫描一次 WAL 目录建立索引（只保留元数据，不把全部 payload 读入内存）。
// 之后所有写入/删除都增量维护索引，不再重复扫描目录。
func (w *eventWAL) ensureIndexLocked() {
	if w.indexed {
		return
	}
	w.indexed = true
	if w.entries == nil {
		w.entries = map[string]*walEntry{}
	}
	if w.dir == "" {
		return
	}
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		p := filepath.Join(w.dir, name)
		if strings.HasSuffix(name, ".tmp") {
			_ = os.Remove(p)
			continue
		}
		if !strings.HasPrefix(name, "wal-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		meta, payload, ok := spoolRead(p)
		if !ok {
			w.failed++
			w.readFailed++
			w.corrupted++
			_ = os.Remove(p)
			continue
		}
		id := meta.EventID
		if id == "" {
			var ev model.BehaviorEvent
			if json.Unmarshal(payload, &ev) == nil {
				id = walEventID(ev)
			}
		}
		if id == "" {
			w.failed++
			w.corrupted++
			_ = os.Remove(p)
			continue
		}
		if _, exists := w.entries[id]; exists {
			// 重复文件：保留先写入的一份，删除多余副本。
			_ = os.Remove(p)
			continue
		}
		createdAt := meta.CreatedAt
		if createdAt.IsZero() {
			createdAt = info.ModTime()
		}
		w.entries[id] = &walEntry{id: id, path: p, size: info.Size(), createdAt: createdAt}
		w.order = append(w.order, id)
		w.bytes += info.Size()
		if len(w.entries) > w.maxPending {
			w.maxPending = len(w.entries)
		}
	}
}

func (w *eventWAL) syncDirLocked() {
	if w.dir != "" {
		syncDir(w.dir)
	}
}

// prepareWALEvent 序列化事件为 spool 信封格式（元数据 + payload_hash + payload）。
func prepareWALEvent(ev model.BehaviorEvent) (id string, wrapped []byte, createdAt time.Time, err error) {
	id = walEventID(ev)
	data, err := json.Marshal(ev)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	createdAt = ev.Time.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	meta := spoolMetadata{
		EventID:        id,
		Severity:       string(ev.Severity),
		EventType:      ev.Rule,
		CreatedAt:      createdAt,
		PayloadHash:    sha256Hex(data),
		DeliveryStatus: "pending",
	}
	envelope := spoolEnvelope{spoolMetadata: meta, Payload: json.RawMessage(data)}
	wrapped, err = json.Marshal(envelope)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	return id, wrapped, createdAt, nil
}

// writeOneLocked 写入单个 WAL 文件（临时文件 → fsync → rename），不执行目录 fsync。
// 目录 fsync 由 WriteBatch 在一批写入后统一执行（组提交），避免每条事件都 fsync 目录。
func (w *eventWAL) writeOneLocked(id string, wrapped []byte, createdAt time.Time) error {
	if _, exists := w.entries[id]; exists {
		return nil // 幂等，避免重复落盘
	}
	if int64(len(wrapped)) > walMaxFileBytes {
		w.failed++
		w.writeFailed++
		return fmt.Errorf("%w: 单条 %d 字节超过 WAL 单文件上限 %d", errWALFull, len(wrapped), walMaxFileBytes)
	}
	if w.bytes+int64(len(wrapped)) > w.maxBytes {
		w.failed++
		w.writeFailed++
		return fmt.Errorf("%w（当前 %d/%d 字节）", errWALFull, w.bytes, w.maxBytes)
	}
	now := time.Now()
	w.seq++
	short := sha256Hex([]byte(id))
	if len(short) > 8 {
		short = short[:8]
	}
	name := fmt.Sprintf("wal-%019d-%06d-%s.json", now.UnixNano(), w.seq, short)
	path := filepath.Join(w.dir, name)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		w.failed++
		w.writeFailed++
		return err
	}
	if _, err := f.Write(wrapped); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		w.failed++
		w.writeFailed++
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		w.failed++
		w.writeFailed++
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		w.failed++
		w.writeFailed++
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		w.failed++
		w.writeFailed++
		return err
	}
	entry := &walEntry{id: id, path: path, size: int64(len(wrapped)), createdAt: createdAt}
	w.entries[id] = entry
	w.order = append(w.order, id)
	w.bytes += entry.size
	w.written++
	if len(w.entries) > w.maxPending {
		w.maxPending = len(w.entries)
	}
	return nil
}

// WriteBatch 批量持久化高危事件：每个文件单独 fsync + rename，全部完成后统一 fsync 目录一次。
// 返回成功持久化的前缀数量与首个错误；返回前已对成功写入的 rename 执行目录 fsync。
// 组提交不牺牲游标正确性：调用方只能提交已成功持久化事件对应的游标。
func (w *eventWAL) WriteBatch(evs []model.BehaviorEvent) (int, error) {
	if w == nil {
		return 0, errors.New("event WAL 未配置")
	}
	if len(evs) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ensureIndexLocked()
	if err := os.MkdirAll(w.dir, 0o755); err != nil {
		w.failed += int64(len(evs))
		w.writeFailed += int64(len(evs))
		return 0, err
	}
	persisted := 0
	renamed := false
	var firstErr error
	for _, ev := range evs {
		id, wrapped, createdAt, err := prepareWALEvent(ev)
		if err != nil {
			w.failed++
			w.writeFailed++
			firstErr = err
			break
		}
		existed := false
		if _, ok := w.entries[id]; ok {
			existed = true
		}
		if err := w.writeOneLocked(id, wrapped, createdAt); err != nil {
			firstErr = err
			break
		}
		if !existed {
			renamed = true
		}
		persisted++
	}
	if renamed {
		w.syncDirLocked()
	}
	return persisted, firstErr
}

// Write 写入单条高危事件（内部走批量路径，单条时同样执行一次目录 fsync）。
func (w *eventWAL) Write(ev model.BehaviorEvent) error {
	_, err := w.WriteBatch([]model.BehaviorEvent{ev})
	return err
}

// Ack 在服务端确认上报后清理 WAL 中对应事件（删除后同步目录）。
func (w *eventWAL) Ack(eventID string) {
	w.AckMany([]string{eventID})
}

// AckMany 批量 ACK：删除对应 WAL 文件后统一 fsync 目录一次，避免逐条产生额外 I/O。
func (w *eventWAL) AckMany(eventIDs []string) int {
	if w == nil || len(eventIDs) == 0 {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ensureIndexLocked()
	removed := 0
	for _, id := range eventIDs {
		if id == "" {
			continue
		}
		e, ok := w.entries[id]
		if !ok {
			continue
		}
		if err := os.Remove(e.path); err == nil || os.IsNotExist(err) {
			w.bytes -= e.size
			if w.bytes < 0 {
				w.bytes = 0
			}
			delete(w.entries, id)
			w.acked++
			removed++
		}
	}
	if removed > 0 {
		w.syncDirLocked()
		w.compactOrderLocked()
	}
	return removed
}

func (w *eventWAL) Has(eventID string) bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ensureIndexLocked()
	_, ok := w.entries[eventID]
	return ok
}

// Replay 启动恢复：返回全部未 ACK 事件（兼容旧接口；Agent 应使用 Pending 分页读取）。
func (w *eventWAL) Replay() []model.BehaviorEvent {
	return w.Pending(0, nil)
}

// Pending 按写入顺序分页读取未 ACK 事件；skip 中的 EventID 跳过（已入内存队列或在途）。
// limit<=0 表示不限制；每次只把本页 payload 读入内存，避免 WAL 积压时一次性占满内存。
func (w *eventWAL) Pending(limit int, skip map[string]struct{}) []model.BehaviorEvent {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ensureIndexLocked()
	var out []model.BehaviorEvent
	for _, id := range w.order {
		if limit > 0 && len(out) >= limit {
			break
		}
		e, ok := w.entries[id]
		if !ok {
			continue
		}
		if skip != nil {
			if _, skipIt := skip[id]; skipIt {
				continue
			}
		}
		meta, payload, ok := spoolRead(e.path)
		if !ok {
			// 损坏/读取失败文件：移除并显式计数，不重复上报损坏内容。
			w.failed++
			w.readFailed++
			w.corrupted++
			_ = os.Remove(e.path)
			w.bytes -= e.size
			if w.bytes < 0 {
				w.bytes = 0
			}
			delete(w.entries, id)
			continue
		}
		var ev model.BehaviorEvent
		if err := json.Unmarshal(payload, &ev); err != nil {
			w.failed++
			w.corrupted++
			_ = os.Remove(e.path)
			w.bytes -= e.size
			if w.bytes < 0 {
				w.bytes = 0
			}
			delete(w.entries, id)
			continue
		}
		if ev.EventID == "" {
			ev.EventID = id
		}
		if ev.Time.IsZero() && !meta.CreatedAt.IsZero() {
			ev.Time = meta.CreatedAt
		}
		if !e.loaded {
			e.loaded = true
			w.replayed++
		}
		out = append(out, ev)
	}
	w.compactOrderLocked()
	return out
}

func (w *eventWAL) compactOrderLocked() {
	if len(w.order) <= len(w.entries)*2+64 {
		return
	}
	kept := make([]string, 0, len(w.entries))
	for _, id := range w.order {
		if _, ok := w.entries[id]; ok {
			kept = append(kept, id)
		}
	}
	w.order = kept
}

// Stats 返回 WAL 可靠性统计。
func (w *eventWAL) Stats() (pending int, written, failed, acked, replayed int64) {
	if w == nil {
		return 0, 0, 0, 0, 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ensureIndexLocked()
	return len(w.entries), w.written, w.failed, w.acked, w.replayed
}

// Backlog 返回 WAL 积压数量、历史最大积压、磁盘占用与最老事件等待时间。
func (w *eventWAL) Backlog() WALBacklog {
	if w == nil {
		return WALBacklog{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ensureIndexLocked()
	b := WALBacklog{
		Pending:     len(w.entries),
		MaxPending:  w.maxPending,
		Bytes:       w.bytes,
		MaxBytes:    w.maxBytes,
		ReadFailed:  w.readFailed,
		Corrupted:   w.corrupted,
		WriteFailed: w.writeFailed,
	}
	if w.maxBytes > 0 {
		b.CapacityPercent = float64(w.bytes) * 100 / float64(w.maxBytes)
		if b.CapacityPercent > 100 {
			b.CapacityPercent = 100
		}
		b.NearFull = b.CapacityPercent >= walNearFullPercent
	}
	for _, id := range w.order {
		if e, ok := w.entries[id]; ok {
			if !e.createdAt.IsZero() {
				if age := time.Since(e.createdAt); age > 0 {
					b.Oldest = age
				}
			}
			break
		}
	}
	return b
}
