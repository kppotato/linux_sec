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
	// walQuarantineRetryPerRound 单轮 Pending 最多重试隔离的异常文件数：
	// 正常事件分页（limit）与异常隔离重试分开，避免一次补发顺带处理几千个异常文件造成磁盘 I/O 峰值。
	walQuarantineRetryPerRound = 8
)

// walQuarantineHashBudgetPerRound 单轮隔离重试的 SHA256 读取总字节预算（测试可调）。
var walQuarantineHashBudgetPerRound int64 = 8 << 20

var errWALFull = errors.New("高危事件 WAL 已达独立容量上限")

// walReadDirFn 读取 WAL 目录（测试可注入目录读取失败以验证索引初始化失败后的重试）。
var walReadDirFn = os.ReadDir

// walEntry WAL 索引项（只保留元数据，payload 在分页读取时按需从磁盘加载）。
type walEntry struct {
	id        string
	path      string
	size      int64
	createdAt time.Time
	loaded    bool // 是否已读取并上报过（用于 replayed 统计）
	// pendingQuarantine 非空表示该条目是隔离失败后仍留在 WAL 目录的异常文件（corrupt / duplicate）：
	// 只计入容量占用并持续重试隔离，绝不作为正常事件输出；隔离成功移走后才移除条目。
	pendingQuarantine string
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
	// Quarantined 被移入 quarantine 目录的损坏/重复文件数（原始文件保留，不删除证据）。
	Quarantined int64
	// IndexFailed 索引初始化失败次数；IndexError 为最近一次错误。
	// 索引初始化失败时不得当作空 WAL：下次访问会重新尝试扫描目录。
	IndexFailed int64
	IndexError  string
	// SyncFailed 目录 fsync 失败次数。
	SyncFailed int64
	// QuarantineFailed 隔离操作自身（rename / 目录 fsync / meta 写入）失败次数。
	QuarantineFailed int64
	// Missing 发现 WAL 文件已不存在（外部删除/并发删除）的次数：从索引移除并记录外部缺失。
	Missing int64
	// Oversized 发现超过单文件上限的异常 WAL 文件次数（不读取内容，直接隔离）。
	Oversized int64
	// AckSyncFailed ACK 删除后目录 fsync 失败累计次数（本地清理不确定，可能导致重启后重复上报）。
	AckSyncFailed int64
	// LastCleanupFailedAt / LastCleanupSuccessAt 最近一次清理目录同步失败/成功时间；
	// CleanupUncertain 表示"当前是否存在尚未确认完成的清理操作"（失败后尚无成功同步）。
	LastCleanupFailedAt  time.Time
	LastCleanupSuccessAt time.Time
	CleanupUncertain     bool
}

// walNearFullPercent WAL 磁盘占用达到该百分比时发出容量预警（不删除任何已落盘高危证据）。
const walNearFullPercent = 80.0

// eventWAL 高危事件可靠落盘 WAL（追加式文件索引，非全量扫描目录）。
// 高危事件在 audit 游标提交前必须先写入 WAL 并同步落盘；服务端 ACK 后才删除。
// WAL 是高危事件的权威待发送队列：内存队列只是缓存，每次 Drain 后按顺序从 WAL 分页补充。
type eventWAL struct {
	mu                   sync.Mutex
	dir                  string
	maxBytes             int64
	entries              map[string]*walEntry // event_id -> 索引项
	order                []string             // 写入/恢复顺序（FIFO）；已 ACK 的条目惰性跳过
	bytes                int64
	written              int64
	failed               int64
	writeFailed          int64
	readFailed           int64
	corrupted            int64
	acked                int64
	replayed             int64
	maxPending           int
	indexed              bool
	indexFailed          int64
	indexErr             string
	quarantined          int64
	quarantineFailed     int64
	missing              int64
	oversized            int64
	syncFailed           int64
	ackSyncFailed        int64
	lastCleanupFailedAt  time.Time
	lastCleanupSuccessAt time.Time
	lastWriteAt          time.Time
	// qCursor 隔离重试独立游标：每轮从不同位置开始，避免异常文件长期集中在队列前面导致处理不均。
	qCursor int
	// dirty 表示存在已 rename 但尚未成功目录 fsync 的文件：下次写批次必须重试目录同步。
	dirty bool
	seq   uint64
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

// quarantineLocked 把损坏/重复的 WAL 文件移入 <wal>/quarantine（统一隔离流程：
// rename → fsync 原目录 → fsync 隔离目录 → 写 meta.json（含 SHA256）并 fsync → fsync 隔离目录），
// 保留原始证据不删除。
// 返回值区分"文件是否已移走"：Moved=false 时原文件仍在 WAL 目录，调用方必须保留索引后续重试；
// Moved=true 时原路径已不存在，调用方从索引移除并保留隔离文件；任一步失败均计入 quarantineFailed。
func (w *eventWAL) quarantineLocked(path, reason string) QuarantineResult {
	return w.quarantineLockedLimit(path, reason, quarantineHashMaxBytes)
}

// quarantineLockedLimit 同 quarantineLocked，但限制本次隔离哈希读取的最大字节数（供每轮哈希预算控制）。
func (w *eventWAL) quarantineLockedLimit(path, reason string, maxHash int64) QuarantineResult {
	if w.dir == "" {
		return QuarantineResult{Err: errors.New("WAL 目录为空")}
	}
	res := quarantineFileLimit("wal", path, filepath.Join(w.dir, "quarantine"), reason, syncDirFn, maxHash)
	if res.NotFound {
		// 文件已不存在（外部删除/并发删除）：从索引移除并记录外部缺失，不算隔离成功也不算正常 ACK。
		w.missing++
		return res
	}
	if res.Err != nil {
		w.quarantineFailed++
	}
	if res.Moved {
		w.quarantined++
	}
	return res
}

// trackUnquarantinedLocked 把隔离失败、仍留在 WAL 目录的异常文件保留进索引：
// kind 为 corrupt（损坏）或 duplicate（重复 EventID）；计入容量占用，
// Pending 每次只重试隔离、绝不作为正常事件输出，成功移走后才移除条目并释放容量。
func (w *eventWAL) trackUnquarantinedLocked(kind, name, path string, size int64, modTime time.Time) {
	key := "unquarantined:" + kind + ":" + name
	if _, exists := w.entries[key]; exists {
		return
	}
	w.entries[key] = &walEntry{id: key, path: path, size: size, createdAt: modTime, pendingQuarantine: kind}
	w.order = append(w.order, key)
	w.bytes += size
	if len(w.entries) > w.maxPending {
		w.maxPending = len(w.entries)
	}
}

// ensureIndexLocked 首次访问时扫描一次 WAL 目录建立索引（只保留元数据，不把全部 payload 读入内存）。
// 之后所有写入/删除都增量维护索引，不再重复扫描目录。
// 只有 ReadDir 成功后才置 indexed=true；失败时返回错误，后续调用会重新尝试初始化，
// 不允许把索引初始化失败当成空 WAL。
func (w *eventWAL) ensureIndexLocked() error {
	if w.indexed {
		return nil
	}
	if w.entries == nil {
		w.entries = map[string]*walEntry{}
	}
	if w.dir == "" {
		w.indexed = true
		return nil
	}
	entries, err := walReadDirFn(w.dir)
	if err != nil {
		if os.IsNotExist(err) {
			// 目录尚未创建：视为空 WAL（WriteBatch 会 MkdirAll），后续写入增量维护索引。
			w.indexErr = ""
			w.indexed = true
			return nil
		}
		w.indexFailed++
		w.indexErr = err.Error()
		return fmt.Errorf("WAL 目录读取失败: %w", err)
	}
	w.indexErr = ""
	// 启动扫描同样受单轮隔离数量与哈希字节预算约束：超出预算的异常文件保留索引（计入容量），
	// 交由后续 Pending 隔离重试调度器处理，优先保证 Agent 尽快可用。
	budget := newQuarantineBudget(walQuarantineRetryPerRound, walQuarantineHashBudgetPerRound)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		p := filepath.Join(w.dir, name)
		if strings.HasSuffix(name, ".tmp") {
			// 崩溃遗留的临时文件（未完成 rename，从未被确认持久化）：安全清理。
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
		if info.Size() > walMaxFileBytes {
			// 超过单文件上限的异常文件：不读取内容（避免内存峰值），直接标记 oversized 并隔离。
			w.failed++
			w.oversized++
			if !budget.allowFile() {
				w.trackUnquarantinedLocked("corrupt", name, p, info.Size(), info.ModTime())
				continue
			}
			res := w.quarantineWithBudgetLocked(p, "WAL 文件超过单文件上限（oversized）", info.Size(), budget)
			if !res.Moved && !res.NotFound {
				w.trackUnquarantinedLocked("corrupt", name, p, info.Size(), info.ModTime())
			}
			continue
		}
		meta, payload, ok := spoolReadLimit(p, walMaxFileBytes)
		if !ok {
			w.failed++
			w.readFailed++
			w.corrupted++
			if !budget.allowFile() {
				w.trackUnquarantinedLocked("corrupt", name, p, info.Size(), info.ModTime())
				continue
			}
			res := w.quarantineWithBudgetLocked(p, "WAL 文件校验失败（JSON 损坏或 payload_hash 不匹配）", info.Size(), budget)
			if !res.Moved && !res.NotFound {
				// 隔离失败且原文件仍在 WAL 目录：不得静默跳过/当成不存在，
				// 保留为待重试条目（计入容量占用），后续 Pending 会再次尝试隔离。
				w.trackUnquarantinedLocked("corrupt", name, p, info.Size(), info.ModTime())
			}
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
			if !budget.allowFile() {
				w.trackUnquarantinedLocked("corrupt", name, p, info.Size(), info.ModTime())
				continue
			}
			res := w.quarantineWithBudgetLocked(p, "WAL 文件缺少可用事件 ID", info.Size(), budget)
			if !res.Moved && !res.NotFound {
				w.trackUnquarantinedLocked("corrupt", name, p, info.Size(), info.ModTime())
			}
			continue
		}
		if _, exists := w.entries[id]; exists {
			// 重复文件：保留先写入的一份，多余副本移入隔离目录（不删除原始证据）。
			// 隔离失败时原文件仍在原目录：建立独立的 duplicate 待重试索引项计入实际容量，
			// 绝不作为正常事件重复发送，后续 Pending 只重试隔离，成功移走后释放容量。
			if !budget.allowFile() {
				w.trackUnquarantinedLocked("duplicate", name, p, info.Size(), info.ModTime())
				continue
			}
			res := w.quarantineWithBudgetLocked(p, "重复事件 ID: "+id, info.Size(), budget)
			if !res.Moved && !res.NotFound {
				w.trackUnquarantinedLocked("duplicate", name, p, info.Size(), info.ModTime())
			}
			continue
		}
		createdAt := meta.CreatedAt
		if createdAt.IsZero() {
			createdAt = info.ModTime()
		}
		w.entries[id] = &walEntry{id: id, path: p, size: info.Size(), createdAt: createdAt}
		w.order = append(w.order, id)
		w.bytes += info.Size()
		// 重启后从已有 WAL 文件恢复最近写入时间（避免健康面板显示无成功写入时间）。
		if mt := info.ModTime(); mt.After(w.lastWriteAt) {
			w.lastWriteAt = mt
		}
		if createdAt.After(w.lastWriteAt) {
			w.lastWriteAt = createdAt
		}
		if len(w.entries) > w.maxPending {
			w.maxPending = len(w.entries)
		}
	}
	w.indexed = true
	return nil
}

// syncDirLocked 对 WAL 目录执行 fsync；成功后才清除 dirty 标记。失败必须返回给调用方。
func (w *eventWAL) syncDirLocked() error {
	if w.dir == "" {
		w.dirty = false
		return nil
	}
	if err := syncDirFn(w.dir); err != nil {
		w.syncFailed++
		return err
	}
	w.dirty = false
	return nil
}

// quarantineWithBudgetLocked 按单轮隔离预算执行隔离：预算耗尽时调用方应保留索引延后处理。
// 哈希预算不足时仍移动隔离，但跳过/截断 SHA256 并标记 sha256_incomplete。
func (w *eventWAL) quarantineWithBudgetLocked(path, reason string, size int64, budget *quarantineBudget) QuarantineResult {
	maxHash := quarantineHashMaxBytes
	if budget != nil {
		maxHash = budget.hashLimit()
	}
	res := w.quarantineLockedLimit(path, reason, maxHash)
	if budget != nil {
		// 按实际读取用于 SHA256 的字节扣减预算，而非文件标称大小（避免 +1/超限统计偏差）。
		budget.spend(res.HashReadBytes)
	}
	return res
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
	w.dirty = true
	if len(w.entries) > w.maxPending {
		w.maxPending = len(w.entries)
	}
	return nil
}

// WriteBatch 批量持久化高危事件：每个文件单独 fsync + rename，全部完成后统一 fsync 目录一次。
// 返回成功持久化的前缀数量与首个错误。
// 目录 fsync 失败时 rename 结果不保证在崩溃后可见，因此返回 persisted=0 与错误，
// 调用方不得据此提交 audit 游标；文件保留在索引中（dirty=true），下次重试会重新执行目录 fsync。
func (w *eventWAL) WriteBatch(evs []model.BehaviorEvent) (int, error) {
	if w == nil {
		return 0, errors.New("event WAL 未配置")
	}
	if len(evs) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.ensureIndexLocked(); err != nil {
		w.failed += int64(len(evs))
		w.writeFailed += int64(len(evs))
		return 0, err
	}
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
	if (renamed || w.dirty) && persisted > 0 {
		if err := w.syncDirLocked(); err != nil {
			// 目录 fsync 失败：不能声明持久化成功，已写入文件保留待重试。
			w.failed += int64(persisted)
			w.writeFailed += int64(persisted)
			if firstErr != nil {
				return 0, fmt.Errorf("WAL 目录 fsync 失败: %v（此前错误: %w）", err, firstErr)
			}
			return 0, fmt.Errorf("WAL 目录 fsync 失败: %w", err)
		}
		w.lastWriteAt = time.Now()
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
// 删除的目录 fsync 失败只会导致崩溃后可能重复上报（不会丢事件），记录 syncFailed 但保留删除结果。
func (w *eventWAL) AckMany(eventIDs []string) int {
	if w == nil || len(eventIDs) == 0 {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.ensureIndexLocked()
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
		// ACK 删除后的目录同步单独计数：只代表"服务端已确认、本地清理"的持久化状态，
		// 不与写入阶段目录 fsync 失败混用；失败只导致重启后可能重复上报，不丢事件。
		if err := syncDirFn(w.dir); err != nil {
			w.ackSyncFailed++
			w.lastCleanupFailedAt = time.Now()
		} else {
			w.lastCleanupSuccessAt = time.Now()
		}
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
	if err := w.ensureIndexLocked(); err != nil {
		return false
	}
	_, ok := w.entries[eventID]
	return ok
}

// Replay 启动恢复：返回全部未 ACK 事件（兼容旧接口；Agent 应使用 Pending 分页读取）。
func (w *eventWAL) Replay() []model.BehaviorEvent {
	return w.Pending(0, nil)
}

// retryQuarantineLocked 重试隔离失败遗留的异常文件（损坏/重复）：
//   - 与正常事件分页（limit）分开，单轮最多重试 walQuarantineRetryPerRound 个文件；
//   - 单轮 SHA256 读取总字节受 walQuarantineHashBudgetPerRound 约束；
//   - 使用独立游标 qCursor 轮转，避免异常文件长期集中在队列前面；
//   - 只重试隔离，绝不把异常文件作为正常事件输出。
func (w *eventWAL) retryQuarantineLocked() {
	if w.dir == "" {
		return
	}
	var ids []string
	for _, id := range w.order {
		if e, ok := w.entries[id]; ok && e.pendingQuarantine != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		w.qCursor = 0
		return
	}
	start := w.qCursor % len(ids)
	if start < 0 {
		start = 0
	}
	budget := newQuarantineBudget(walQuarantineRetryPerRound, walQuarantineHashBudgetPerRound)
	done := 0
	for i := 0; i < len(ids) && budget.allowFile() && defaultBackground.AllowMore(); i++ {
		id := ids[(start+i)%len(ids)]
		e, ok := w.entries[id]
		if !ok || e.pendingQuarantine == "" {
			continue
		}
		reason := "读取 WAL 文件失败或校验不通过"
		if e.pendingQuarantine == "duplicate" {
			reason = "重复事件 ID（隔离重试）"
		}
		res := w.quarantineWithBudgetLocked(e.path, reason, e.size, budget)
		done++
		if res.Moved || res.NotFound {
			w.bytes -= e.size
			if w.bytes < 0 {
				w.bytes = 0
			}
			delete(w.entries, id)
		}
	}
	w.qCursor = (start + done) % len(ids)
}

// Pending 按写入顺序分页读取未 ACK 事件；skip 中的 EventID 跳过（已入内存队列或在途）。
// limit<=0 表示不限制；每次只把本页 payload 读入内存，避免 WAL 积压时一次性占满内存。
func (w *eventWAL) Pending(limit int, skip map[string]struct{}) []model.BehaviorEvent {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.ensureIndexLocked(); err != nil {
		return nil
	}
	// 异常隔离重试独立于正常事件分页（limit）与游标，受单轮数量与哈希字节预算约束。
	w.retryQuarantineLocked()
	var out []model.BehaviorEvent
	for _, id := range w.order {
		if limit > 0 && len(out) >= limit {
			break
		}
		e, ok := w.entries[id]
		if !ok {
			continue
		}
		if e.pendingQuarantine != "" {
			// 隔离失败遗留的异常文件已由 retryQuarantineLocked 按预算处理：绝不作为正常事件输出。
			continue
		}
		if skip != nil {
			if _, skipIt := skip[id]; skipIt {
				continue
			}
		}
		meta, payload, ok := spoolReadLimit(e.path, walMaxFileBytes)
		if !ok {
			// 正常事件读取循环只负责读取/输出正常事件：发现损坏文件仅标记 pendingQuarantine，
			// 不在本轮直接隔离，统一交由下一轮 retryQuarantineLocked 按数量/哈希预算处理。
			if e.pendingQuarantine == "" {
				w.failed++
				w.readFailed++
				w.corrupted++
				e.pendingQuarantine = "corrupt"
			}
			continue
		}
		var ev model.BehaviorEvent
		if err := json.Unmarshal(payload, &ev); err != nil {
			// 同损坏文件：只标记 pendingQuarantine，交由独立隔离重试调度器按预算处理。
			if e.pendingQuarantine == "" {
				w.failed++
				w.corrupted++
				e.pendingQuarantine = "corrupt"
			}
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

// LastWriteAt 返回最近一次成功完成目录 fsync 的 WAL 写入时间。
func (w *eventWAL) LastWriteAt() time.Time {
	if w == nil {
		return time.Time{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	// 首次访问时先建立索引：从已有 WAL 文件恢复最近写入时间，避免重启后显示为空。
	_ = w.ensureIndexLocked()
	return w.lastWriteAt
}

// Stats 返回 WAL 可靠性统计。
func (w *eventWAL) Stats() (pending int, written, failed, acked, replayed int64) {
	if w == nil {
		return 0, 0, 0, 0, 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.ensureIndexLocked()
	return len(w.entries), w.written, w.failed, w.acked, w.replayed
}

// Backlog 返回 WAL 积压数量、历史最大积压、磁盘占用与最老事件等待时间。
func (w *eventWAL) Backlog() WALBacklog {
	if w == nil {
		return WALBacklog{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.ensureIndexLocked()
	b := WALBacklog{
		Pending:              len(w.entries),
		MaxPending:           w.maxPending,
		Bytes:                w.bytes,
		MaxBytes:             w.maxBytes,
		ReadFailed:           w.readFailed,
		Corrupted:            w.corrupted,
		WriteFailed:          w.writeFailed,
		Quarantined:          w.quarantined,
		IndexFailed:          w.indexFailed,
		IndexError:           w.indexErr,
		SyncFailed:           w.syncFailed,
		QuarantineFailed:     w.quarantineFailed,
		Missing:              w.missing,
		Oversized:            w.oversized,
		AckSyncFailed:        w.ackSyncFailed,
		LastCleanupFailedAt:  w.lastCleanupFailedAt,
		LastCleanupSuccessAt: w.lastCleanupSuccessAt,
		CleanupUncertain:     w.lastCleanupFailedAt.After(w.lastCleanupSuccessAt),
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
