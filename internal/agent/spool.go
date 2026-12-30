package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 本地 spool 磁盘容量保护参数（初始值，可按配置覆盖，需按生产实测调整）。
var (
	DefaultSpoolMaxBytes     int64 = 100 << 20          // 总容量上限 100MB
	DefaultSpoolHighMaxBytes int64 = 32 << 20           // 高危事件独立容量预算 32MB（普通事件不能挤占，高危也不淘汰旧高危）
	DefaultSpoolMaxFileBytes int64 = 256 << 10          // 单文件上限 256KB
	DefaultSpoolMaxAge             = 7 * 24 * time.Hour // 普通事件保留期限 7 天
)

// spool 索引校准与单次淘汰上限：
//   - 写入不再每次全量扫描目录，改为启动/首次访问校验一次 + 增量维护 + 定期校准；
//   - 单次写入最多淘汰 spoolMaxEvictPerWrite 个普通文件，避免积压恢复时集中删除产生 I/O 尖峰。
const (
	spoolCalibrateInterval = 5 * time.Minute
	spoolCalibrateOps      = 1024
	spoolMaxEvictPerWrite  = 32
	// spoolQuarantinePerRound 单轮（启动校准/补发/重试）最多隔离的异常 spool 文件数。
	spoolQuarantinePerRound = 8
)

// spoolQuarantineHashBudgetPerRound 单轮隔离 SHA256 读取总字节预算（测试可调）。
var spoolQuarantineHashBudgetPerRound int64 = 8 << 20

var (
	errSpoolFull   = errors.New("本地 spool 已达容量上限，普通事件未持久化")
	errSpoolTooBig = errors.New("单条上报超过 spool 单文件上限")
	spoolDropped   int64
	// spoolHighDropped 高危事件因容量/目录同步失败未能持久化的次数。
	// 高危事件不淘汰旧高危事件：满时拒绝新事件，并通过独立告警暴露"高危也可能无法保存"。
	spoolHighDropped int64
	// spoolQuarantined 移入 quarantine 的损坏/无法解析 spool 文件数（原始证据保留，不删除）。
	spoolQuarantined int64
	// spoolQuarantineFailed 隔离操作自身失败次数（rename/目录 fsync/meta 写入）。
	spoolQuarantineFailed int64
	// spoolDeleteSyncFailed spool 批量删除后目录 fsync 失败次数（可能导致重启后重复上报）。
	spoolDeleteSyncFailed int64
	// spoolMissing 发现 spool 文件已不存在（外部删除/并发删除）的次数。
	spoolMissing int64
	// spoolOversized 发现超过单文件上限的异常 spool 文件次数（不读取内容，直接隔离）。
	spoolOversized int64
)

var (
	spoolCleanupMu            sync.Mutex
	spoolLastCleanupFailedAt  time.Time
	spoolLastCleanupSuccessAt time.Time
)

// SpoolDropped 返回因磁盘容量保护未能持久化/被淘汰的普通事件数。
func SpoolDropped() int64 { return atomic.LoadInt64(&spoolDropped) }

// SpoolHighDropped 返回未能持久化的高危事件数（容量耗尽/目录 fsync 失败）。
func SpoolHighDropped() int64 { return atomic.LoadInt64(&spoolHighDropped) }

// SpoolQuarantined 返回被移入 quarantine 的损坏/无法解析 spool 文件数。
func SpoolQuarantined() int64 { return atomic.LoadInt64(&spoolQuarantined) }

// SpoolQuarantineFailed 返回隔离操作自身失败次数。
func SpoolQuarantineFailed() int64 { return atomic.LoadInt64(&spoolQuarantineFailed) }

// SpoolDeleteSyncFailed 返回 spool 删除后目录 fsync 失败累计次数。
func SpoolDeleteSyncFailed() int64 { return atomic.LoadInt64(&spoolDeleteSyncFailed) }

// SpoolMissing 返回发现 spool 文件已不存在（外部删除/并发删除）的次数。
func SpoolMissing() int64 { return atomic.LoadInt64(&spoolMissing) }

// SpoolOversized 返回发现超过单文件上限的异常 spool 文件次数。
func SpoolOversized() int64 { return atomic.LoadInt64(&spoolOversized) }

// spoolCleanupStatus 返回当前 spool 清理状态是否不确定（最近一次删除目录同步失败后尚无成功同步）
// 以及最近一次失败/成功时间。
func spoolCleanupStatus() (uncertain bool, failedAt, successAt time.Time) {
	spoolCleanupMu.Lock()
	defer spoolCleanupMu.Unlock()
	return spoolLastCleanupFailedAt.After(spoolLastCleanupSuccessAt), spoolLastCleanupFailedAt, spoolLastCleanupSuccessAt
}

// spoolMetadata 结构化事件元数据：恢复时按真实事件等级判断优先级，而非仅凭文件名。
type spoolMetadata struct {
	EventID        string    `json:"event_id"`
	Severity       string    `json:"severity,omitempty"`
	EventType      string    `json:"event_type,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	PayloadHash    string    `json:"payload_hash"`
	DeliveryStatus string    `json:"delivery_status"`
}

type spoolEnvelope struct {
	spoolMetadata
	Payload    json.RawMessage `json:"payload"`
	RawPayload bool            `json:"raw_payload,omitempty"` // 非 JSON 原始字节以 JSON 字符串承载
}

type spoolFile struct {
	path     string
	size     int64
	modTime  time.Time
	highRisk bool
}

// SpoolStats spool 积压与容量快照（用于 Agent 自身健康状态上报）。
type SpoolStats struct {
	Pending          int
	HighPending      int
	NormalPending    int
	Bytes            int64
	HighBytes        int64
	NormalBytes      int64
	Dropped          int64
	HighDropped      int64
	Quarantined      int64
	QuarantineFailed int64
	DeleteSyncFailed int64
	Missing          int64
	Oversized        int64
}

// spoolIndex 单个 spool 目录的增量容量索引。
type spoolIndex struct {
	mu          sync.Mutex
	dir         string
	ready       bool
	files       map[string]spoolFile
	normalBytes int64
	highBytes   int64
	lastCalib   time.Time
	ops         int
}

var (
	spoolIdxMu sync.Mutex
	spoolIdxes = map[string]*spoolIndex{}
)

func spoolIndexFor(dir string) *spoolIndex {
	spoolIdxMu.Lock()
	defer spoolIdxMu.Unlock()
	idx, ok := spoolIdxes[dir]
	if !ok {
		idx = &spoolIndex{dir: dir, files: map[string]spoolFile{}}
		spoolIdxes[dir] = idx
	}
	return idx
}

// resetSpoolIndexes 仅供测试清理全局索引（避免不同测试/重配置后缓存串扰）。
func resetSpoolIndexes() {
	spoolIdxMu.Lock()
	spoolIdxes = map[string]*spoolIndex{}
	spoolIdxMu.Unlock()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isHighSeverity(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high":
		return true
	}
	return false
}

// inferSeverity 从原始 payload 中尽力提取严重度与事件 ID（兼容旧版裸 JSON spool）。
func inferSeverity(data []byte) (severity, eventID string) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return "", ""
	}
	if v, ok := obj["event_id"]; ok {
		_ = json.Unmarshal(v, &eventID)
	}
	if v, ok := obj["severity"]; ok {
		_ = json.Unmarshal(v, &severity)
		if severity != "" {
			return severity, eventID
		}
	}
	for _, key := range []string{"events", "nodes"} {
		v, ok := obj[key]
		if !ok {
			continue
		}
		var list []map[string]json.RawMessage
		if err := json.Unmarshal(v, &list); err != nil {
			continue
		}
		for _, item := range list {
			if s, ok := item["severity"]; ok {
				var sev string
				if json.Unmarshal(s, &sev) == nil && isHighSeverity(sev) {
					return sev, eventID
				}
			}
		}
	}
	return "", eventID
}

// spoolIsHigh 恢复时判断 spool 文件是否属于高危事件：优先看元数据真实等级，文件名前缀仅作兼容兜底。
func spoolIsHigh(meta spoolMetadata, name string) bool {
	return isHighSeverity(meta.Severity) || strings.HasPrefix(name, "incident-")
}

func spoolWrite(dir, prefix string, data []byte, highRisk bool, maxBytes int64) (string, error) {
	sev, eventID := inferSeverity(data)
	if highRisk && sev == "" {
		sev = "high"
	}
	meta := spoolMetadata{
		EventID:        eventID,
		Severity:       sev,
		EventType:      strings.TrimSuffix(prefix, "-"),
		CreatedAt:      time.Now().UTC(),
		DeliveryStatus: "pending",
	}
	return spoolWriteMeta(dir, prefix, meta, data, highRisk, maxBytes)
}

// spoolWriteMeta 以结构化元数据 + 原子落盘（临时文件 → fsync → rename → 目录 fsync）写入 spool。
func spoolWriteMeta(dir, prefix string, meta spoolMetadata, data []byte, highRisk bool, maxBytes int64) (string, error) {
	return spoolWriteMetaNamed(dir, prefix, "", meta, data, highRisk, maxBytes)
}

// spoolWriteMetaNamed 与 spoolWriteMeta 相同，但支持指定确定性文件名 name（非空时使用）。
func spoolWriteMetaNamed(dir, prefix, name string, meta spoolMetadata, data []byte, highRisk bool, maxBytes int64) (string, error) {
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = time.Now().UTC()
	}
	if meta.DeliveryStatus == "" {
		meta.DeliveryStatus = "pending"
	}
	if meta.Severity == "" && highRisk {
		meta.Severity = "high"
	}
	payload := json.RawMessage(data)
	raw := false
	if !json.Valid(data) {
		b, err := json.Marshal(string(data))
		if err != nil {
			return "", err
		}
		payload, raw = b, true
	}
	if meta.PayloadHash == "" {
		meta.PayloadHash = sha256Hex(payload)
	}
	envelope := spoolEnvelope{spoolMetadata: meta, Payload: payload, RawPayload: raw}
	wrapped, err := json.Marshal(envelope)
	if err != nil {
		return "", err
	}
	return spoolWriteBytesNamed(dir, name, prefix, wrapped, highRisk, maxBytes)
}

func spoolWriteBytes(dir, prefix string, data []byte, highRisk bool, maxBytes int64) (string, error) {
	return spoolWriteBytesNamed(dir, "", prefix, data, highRisk, maxBytes)
}

// spoolWriteBytesNamed 与 spoolWriteBytes 相同，但 name 非空时使用确定性文件名（而非时间戳命名）。
func spoolWriteBytesNamed(dir, name, prefix string, data []byte, highRisk bool, maxBytes int64) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if maxBytes <= 0 {
		maxBytes = DefaultSpoolMaxBytes
	}
	size := int64(len(data))
	drop := func(err error) (string, error) {
		atomic.AddInt64(&spoolDropped, 1)
		if highRisk {
			atomic.AddInt64(&spoolHighDropped, 1)
		}
		return "", err
	}
	if size > DefaultSpoolMaxFileBytes {
		return drop(fmt.Errorf("%w: %d > %d", errSpoolTooBig, size, DefaultSpoolMaxFileBytes))
	}
	// 单条数据已超过总容量上限：直接拒绝，避免先删除旧文件仍无法写入。
	if size > maxBytes {
		return drop(fmt.Errorf("%w（单条 %d 字节超过 spool 总上限 %d）", errSpoolFull, size, maxBytes))
	}
	idx := spoolIndexFor(dir)
	idx.mu.Lock()
	defer idx.mu.Unlock()
	now := time.Now()
	if err := idx.prepareLocked(now); err != nil {
		return "", err
	}
	highLimit := DefaultSpoolHighMaxBytes
	if highLimit <= 0 || highLimit > maxBytes {
		highLimit = maxBytes
	}
	if highRisk {
		// 先检查高危独立预算：预算已满时直接拒绝，不先淘汰普通事件造成不必要的数据损失。
		if idx.highBytes+size > highLimit {
			return drop(fmt.Errorf("%w（高危事件未持久化：高危 %d/%d 字节，总计 %d/%d 字节）",
				errSpoolFull, idx.highBytes+size, highLimit, idx.normalBytes+idx.highBytes, maxBytes))
		}
		// 高危事件只淘汰可丢弃的普通事件，绝不淘汰其他高危事件（未确认证据不可被容量机制删除）。
		if idx.normalBytes+idx.highBytes+size > maxBytes {
			idx.evictNormalLocked(maxBytes - size)
		}
		if idx.normalBytes+idx.highBytes+size > maxBytes {
			return drop(fmt.Errorf("%w（高危事件未持久化：高危 %d/%d 字节，总计 %d/%d 字节）",
				errSpoolFull, idx.highBytes+size, highLimit, idx.normalBytes+idx.highBytes+size, maxBytes))
		}
	} else {
		if idx.normalBytes+idx.highBytes+size > maxBytes {
			idx.evictNormalLocked(maxBytes - size)
		}
		if idx.normalBytes+idx.highBytes+size > maxBytes {
			return drop(fmt.Errorf("%w（当前 %d/%d 字节，高危事件不参与淘汰）", errSpoolFull, idx.normalBytes+idx.highBytes, maxBytes))
		}
	}

	if name == "" {
		name = fmt.Sprintf("%s%d.json", prefix, now.UnixNano())
	}
	path := filepath.Join(dir, name)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	// 目录 fsync 失败意味着 rename 结果在断电/崩溃后不保证可见：不得向调用方声明已可靠暂存。
	if err := syncDirFn(dir); err != nil {
		_ = os.Remove(path)
		return drop(fmt.Errorf("spool 目录 fsync 失败: %w", err))
	}
	idx.files[path] = spoolFile{path: path, size: size, modTime: now, highRisk: highRisk}
	if highRisk {
		idx.highBytes += size
	} else {
		idx.normalBytes += size
	}
	idx.ops++
	return path, nil
}

// prepareLocked 首次访问做一次完整校验；之后仅在超时/操作数达到阈值时重新校准，避免每次写入全量扫描目录。
func (idx *spoolIndex) prepareLocked(now time.Time) error {
	if idx.ready && now.Sub(idx.lastCalib) < spoolCalibrateInterval && idx.ops < spoolCalibrateOps {
		return nil
	}
	// 周期性校准属于非关键后台任务：压力/严重模式下延迟，保留已有容量索引与证据，恢复后校准。
	if idx.ready && !defaultBackground.Allow(bgTaskSpoolCalibration) {
		idx.lastCalib = now
		return nil
	}
	return idx.scanLocked(now)
}

func (idx *spoolIndex) scanLocked(now time.Time) error {
	entries, err := os.ReadDir(idx.dir)
	if err != nil {
		if os.IsNotExist(err) {
			idx.files = map[string]spoolFile{}
			idx.normalBytes, idx.highBytes = 0, 0
			idx.ready = true
			idx.lastCalib = now
			idx.ops = 0
			return nil
		}
		return err
	}
	files := map[string]spoolFile{}
	var normalBytes, highBytes int64
	// 启动/校准扫描与运行期间隔离重试共用同一预算：超出本轮数量/哈希预算的异常文件保留在容量索引中
	// （按高危保护、不参与淘汰），由后续补发/校准轮次继续隔离，避免启动恢复阶段集中处理几千个异常文件。
	budget := newQuarantineBudget(spoolQuarantinePerRound, spoolQuarantineHashBudgetPerRound)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".tmp") {
			// 启动恢复时清理上次崩溃遗留的临时文件。
			_ = os.Remove(filepath.Join(idx.dir, name))
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		p := filepath.Join(idx.dir, name)
		info, err := e.Info()
		if err != nil {
			continue
		}
		if DefaultSpoolMaxFileBytes > 0 && info.Size() > DefaultSpoolMaxFileBytes {
			// 超过单文件上限的异常文件：不读取内容，直接隔离（避免把超大文件读入内存）。
			atomic.AddInt64(&spoolDropped, 1)
			atomic.AddInt64(&spoolOversized, 1)
			if !budget.allowFile() {
				sf := spoolFile{path: p, size: info.Size(), modTime: info.ModTime(), highRisk: true}
				files[p] = sf
				highBytes += sf.size
				continue
			}
			res := spoolQuarantineFile(idx.dir, p, "spool 文件超过单文件上限（oversized）", info.Size(), budget)
			if res.NotFound || res.Moved {
				continue
			}
			sf := spoolFile{path: p, size: info.Size(), modTime: info.ModTime(), highRisk: true}
			files[p] = sf
			highBytes += sf.size
			continue
		}
		meta, _, ok := spoolRead(p)
		if !ok {
			// 完整性校验失败或元数据损坏：移入 quarantine 保留证据（不直接删除），
			// 尤其 incident spool 含入侵节点/进程链/关联信号，WAL 原始事件未必能完整重建。
			atomic.AddInt64(&spoolDropped, 1)
			if !budget.allowFile() {
				sf := spoolFile{path: p, size: info.Size(), modTime: info.ModTime(), highRisk: true}
				files[p] = sf
				highBytes += sf.size
				continue
			}
			res := spoolQuarantineFile(idx.dir, p, "spool 文件校验失败（JSON 损坏或 payload_hash 不匹配）", info.Size(), budget)
			if res.NotFound || res.Moved {
				continue
			}
			// 隔离失败且原文件仍在原目录：不得当作不存在，保留在容量索引中
			// （按高危保护、不参与淘汰），后续校准/补发会再次尝试隔离。
			sf := spoolFile{path: p, size: info.Size(), modTime: info.ModTime(), highRisk: true}
			files[p] = sf
			highBytes += sf.size
			continue
		}
		hr := spoolIsHigh(meta, name)
		if !hr && now.Sub(info.ModTime()) > DefaultSpoolMaxAge {
			_ = os.Remove(p)
			continue
		}
		sf := spoolFile{path: p, size: info.Size(), modTime: info.ModTime(), highRisk: hr}
		files[p] = sf
		if hr {
			highBytes += sf.size
		} else {
			normalBytes += sf.size
		}
	}
	idx.files = files
	idx.normalBytes = normalBytes
	idx.highBytes = highBytes
	idx.ready = true
	idx.lastCalib = now
	idx.ops = 0
	return nil
}

// evictNormalLocked 在总容量不足时按「最旧优先」淘汰普通事件；高危事件永不被淘汰。
// 单次调用最多删除 spoolMaxEvictPerWrite 个文件，剩余空间不足时由调用方拒绝本次写入。
func (idx *spoolIndex) evictNormalLocked(target int64) {
	if target < 0 {
		target = 0
	}
	var cands []spoolFile
	for _, f := range idx.files {
		if !f.highRisk {
			cands = append(cands, f)
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].modTime.Equal(cands[j].modTime) {
			return cands[i].modTime.Before(cands[j].modTime)
		}
		return cands[i].path < cands[j].path
	})
	evicted := 0
	for _, f := range cands {
		if idx.normalBytes+idx.highBytes <= target || evicted >= spoolMaxEvictPerWrite {
			break
		}
		if err := os.Remove(f.path); err == nil || os.IsNotExist(err) {
			delete(idx.files, f.path)
			idx.normalBytes -= f.size
			if idx.normalBytes < 0 {
				idx.normalBytes = 0
			}
			atomic.AddInt64(&spoolDropped, 1)
			evicted++
		}
	}
	if evicted > 0 {
		// 批量淘汰后统一同步目录一次，避免逐文件 fsync。
		syncSpoolDir(idx.dir)
	}
}

// spoolFileOversized 判断 spool 文件是否超过单文件上限（不读取内容）。
func spoolFileOversized(path string) bool {
	if DefaultSpoolMaxFileBytes <= 0 {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Size() > DefaultSpoolMaxFileBytes
}

// spoolDelete 删除单个 spool 文件并增量更新容量索引；返回是否实际删除。
// 不在内部 fsync 目录：由批量删除调用方统一 fsync 一次，避免逐文件磁盘同步开销。
func spoolDelete(dir, path string) bool {
	removed := false
	if err := os.Remove(path); err == nil || os.IsNotExist(err) {
		removed = true
	} else {
		return false
	}
	spoolForget(dir, path)
	return removed
}

// spoolForget 仅从容量索引移除记录（不删除磁盘文件，用于已移入 quarantine 的文件）。
func spoolForget(dir, path string) {
	idx := spoolIndexFor(dir)
	idx.mu.Lock()
	if f, ok := idx.files[path]; ok {
		delete(idx.files, path)
		if f.highRisk {
			idx.highBytes -= f.size
			if idx.highBytes < 0 {
				idx.highBytes = 0
			}
		} else {
			idx.normalBytes -= f.size
			if idx.normalBytes < 0 {
				idx.normalBytes = 0
			}
		}
	}
	idx.ops++
	idx.mu.Unlock()
}

// spoolQuarantine 将损坏/无法解析的 spool 文件移入 quarantine（统一隔离流程，保留证据）并更新索引。
// 与 WAL 使用同一判断：只有文件确实已移离原目录才从容量索引移除；rename 失败时原文件仍在，
// 保留索引与容量占用并累计 quarantine_failed，避免高估可用空间。
func spoolQuarantine(dir, path, reason string) {
	size := int64(0)
	if info, err := os.Stat(path); err == nil {
		size = info.Size()
	}
	res := spoolQuarantineFile(dir, path, reason, size, nil)
	if res.NotFound || res.Moved {
		spoolForget(dir, path)
	}
}

// spoolQuarantineFile 按单轮预算执行隔离并计数（不更新容量索引，由调用方决定是否 forget）。
// 哈希预算不足时仍移动隔离但跳过/截断 SHA256（标记 sha256_incomplete）。
func spoolQuarantineFile(dir, path, reason string, size int64, budget *quarantineBudget) QuarantineResult {
	maxHash := quarantineHashMaxBytes
	if budget != nil {
		maxHash = budget.hashLimit()
	}
	res := quarantineFileLimit("spool", path, filepath.Join(dir, "quarantine"), reason, syncDirFn, maxHash)
	if budget != nil {
		// 按实际读取用于 SHA256 的字节扣减预算（未移动/哈希失败通常为 0，不虚扣）。
		budget.spend(res.HashReadBytes)
	}
	if res.Err != nil {
		atomic.AddInt64(&spoolQuarantineFailed, 1)
	}
	if res.NotFound {
		// 文件已不存在（外部删除/并发删除）：记录外部缺失。
		atomic.AddInt64(&spoolMissing, 1)
		return res
	}
	if res.Moved {
		atomic.AddInt64(&spoolQuarantined, 1)
	}
	return res
}

// spoolQuarantineBudget 补发路径使用的预算化隔离：受单轮数量/哈希预算约束，
// 返回是否已处理（移动/不存在/失败）。预算耗尽时返回 false，文件保留待下轮处理。
func spoolQuarantineBudget(dir, path, reason string, budget *quarantineBudget) bool {
	if budget != nil && !budget.allowFile() {
		return false
	}
	// 单轮时间预算耗尽时停止非紧急隔离，保留文件待下轮继续（不影响高危持久化）。
	if !defaultBackground.AllowMore() {
		return false
	}
	size := int64(0)
	if info, err := os.Stat(path); err == nil {
		size = info.Size()
	}
	res := spoolQuarantineFile(dir, path, reason, size, budget)
	if res.NotFound || res.Moved {
		spoolForget(dir, path)
	}
	return true
}

// syncSpoolDir 批量删除/变更后统一同步 spool 目录；失败计数并记录时间，
// 当前清理状态是否不确定由最近一次失败/成功时间判断（后续同步成功后恢复）。
func syncSpoolDir(dir string) {
	now := time.Now()
	if err := syncDirFn(dir); err != nil {
		atomic.AddInt64(&spoolDeleteSyncFailed, 1)
		spoolCleanupMu.Lock()
		spoolLastCleanupFailedAt = now
		spoolCleanupMu.Unlock()
		return
	}
	spoolCleanupMu.Lock()
	spoolLastCleanupSuccessAt = now
	spoolCleanupMu.Unlock()
}

// spoolSnapshot 返回 spool 积压与容量快照（心跳健康状态使用；只在索引到期时校准一次）。
func spoolSnapshot(dir string) SpoolStats {
	idx := spoolIndexFor(dir)
	idx.mu.Lock()
	defer idx.mu.Unlock()
	_ = idx.prepareLocked(time.Now())
	st := SpoolStats{
		Bytes:            idx.normalBytes + idx.highBytes,
		HighBytes:        idx.highBytes,
		NormalBytes:      idx.normalBytes,
		Dropped:          SpoolDropped(),
		HighDropped:      SpoolHighDropped(),
		Quarantined:      SpoolQuarantined(),
		QuarantineFailed: SpoolQuarantineFailed(),
		DeleteSyncFailed: SpoolDeleteSyncFailed(),
		Missing:          SpoolMissing(),
		Oversized:        SpoolOversized(),
	}
	for _, f := range idx.files {
		st.Pending++
		if f.highRisk {
			st.HighPending++
		} else {
			st.NormalPending++
		}
	}
	return st
}

// spoolRead 读取并校验 spool 文件（默认按单文件上限限量读取），返回结构化元数据与原始 payload。
// 兼容旧版裸 JSON；payload_hash 不匹配时判定为损坏。
func spoolRead(path string) (spoolMetadata, []byte, bool) {
	return spoolReadLimit(path, DefaultSpoolMaxFileBytes)
}

// spoolReadLimit 读取并校验 spool 文件，先检查文件大小，超过 maxBytes 直接判定不可用（不读取完整内容）；
// 读取时使用 LimitReader(maxBytes+1) 防止文件在校验期间增长导致内存峰值。
func spoolReadLimit(path string, maxBytes int64) (spoolMetadata, []byte, bool) {
	f, err := os.Open(path)
	if err != nil {
		return spoolMetadata{}, nil, false
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && maxBytes > 0 && fi.Size() > maxBytes {
		return spoolMetadata{}, nil, false
	}
	var data []byte
	if maxBytes > 0 {
		data, err = io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err == nil && int64(len(data)) > maxBytes {
			return spoolMetadata{}, nil, false
		}
	} else {
		data, err = io.ReadAll(f)
	}
	if err != nil {
		return spoolMetadata{}, nil, false
	}
	var env spoolEnvelope
	if err := json.Unmarshal(data, &env); err == nil && len(env.Payload) > 0 && env.PayloadHash != "" {
		payload, err := env.Payload.MarshalJSON()
		if err != nil {
			return spoolMetadata{}, nil, false
		}
		if env.PayloadHash != sha256Hex(payload) {
			return spoolMetadata{}, nil, false
		}
		if env.RawPayload {
			var raw string
			if json.Unmarshal(payload, &raw) != nil {
				return spoolMetadata{}, nil, false
			}
			payload = []byte(raw)
		}
		return env.spoolMetadata, payload, true
	}
	// 旧版裸 JSON：仅当内容是合法 JSON 时才接受，否则判定损坏（避免任意垃圾字节被当作报告反复上报）。
	if !json.Valid(data) {
		return spoolMetadata{}, nil, false
	}
	sev, eventID := inferSeverity(data)
	return spoolMetadata{
		EventID:   eventID,
		Severity:  sev,
		CreatedAt: time.Now().UTC(),
	}, data, true
}
