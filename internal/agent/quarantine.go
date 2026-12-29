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
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// errNoAtomicMoveUnsupported 当前平台/文件系统不支持原子 no-replace 移动（如不支持硬链接）。
// 此时宁可隔离失败保留源文件并告警，也不使用存在覆盖风险的 os.Rename。
var errNoAtomicMoveUnsupported = errors.New("文件系统不支持原子 no-replace 隔离移动")

// quarantineModeScale 按统一后台调度器的资源模式缩放隔离预算：NORMAL 全量，PRESSURE 减半数量/四分之一哈希，
// CRITICAL 返回 (0,0) 表示暂停非紧急隔离（文件保留索引，恢复后继续）。
func quarantineModeScale(baseFiles int, baseHash int64) (files int, hash int64) {
	return defaultBackground.modeScale(baseFiles, baseHash)
}

// 隔离移动失败分类与冷却：按文件系统维度维护冷却截止时间，一个文件系统不支持/不可写
// 不影响其他文件系统上的正常隔离；不同错误类型使用不同冷却时长（重试策略）。
const (
	moveErrUnsupported = "unsupported"  // 文件系统不支持原子 no-replace
	moveErrPermission  = "permission"   // 权限不足
	moveErrReadOnly    = "readonly"     // 只读文件系统
	moveErrCrossDevice = "cross_device" // 跨设备
	moveErrIO          = "io"           // 临时 I/O 错误
	moveErrOther       = "other"
)

func moveErrCooldown(kind string) time.Duration {
	switch kind {
	case moveErrUnsupported:
		return 5 * time.Minute
	case moveErrPermission:
		return 5 * time.Minute
	case moveErrReadOnly:
		return 10 * time.Minute
	case moveErrCrossDevice:
		return time.Minute
	case moveErrIO:
		return 30 * time.Second
	default:
		return time.Minute
	}
}

// classifyMoveError 区分原子移动失败类型，用于不同重试策略与告警。
func classifyMoveError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, errNoAtomicMoveUnsupported) {
		return moveErrUnsupported
	}
	if os.IsPermission(err) {
		return moveErrPermission
	}
	if isReadOnlyFS(err) {
		return moveErrReadOnly
	}
	if isCrossDevice(err) {
		return moveErrCrossDevice
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return moveErrIO
	}
	return moveErrOther
}

var (
	// fsKeyFn 文件系统标识（测试可注入以模拟不同文件系统）。
	fsKeyFn = fsKey
	// quarantineCooldownMu 保护按文件系统维度的隔离冷却表：fsKey -> 冷却截止时间。
	quarantineCooldownMu       sync.Mutex
	quarantineCooldown         = map[string]time.Time{}
	quarantineUnsupportedCount int64
	quarantineMoveErrCounts    sync.Map // kind -> *int64
)

// QuarantineAtomicMoveUnsupported 返回检测到当前文件系统不支持原子 no-replace 隔离移动的累计次数。
func QuarantineAtomicMoveUnsupported() int64 {
	return atomic.LoadInt64(&quarantineUnsupportedCount)
}

// QuarantineMoveErrorCount 返回指定错误类型的累计次数（unsupported/permission/readonly/cross_device/io/other）。
func QuarantineMoveErrorCount(kind string) int64 {
	if v, ok := quarantineMoveErrCounts.Load(kind); ok {
		if p, ok := v.(*int64); ok {
			return atomic.LoadInt64(p)
		}
	}
	return 0
}

// quarantineMoveErrorBreakdown 返回按文件系统冷却错误分类的累计次数快照。
func quarantineMoveErrorBreakdown() map[string]int64 {
	out := map[string]int64{}
	for _, kind := range []string{moveErrUnsupported, moveErrPermission, moveErrReadOnly, moveErrCrossDevice, moveErrIO, moveErrOther} {
		if n := QuarantineMoveErrorCount(kind); n > 0 {
			out[kind] = n
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

const (
	quarantineCooldownMaxEntries    = 1024
	quarantineCooldownSweepInterval = 5 * time.Minute
)

const quarantineEvictionRecentWindow = 5 * time.Minute

var (
	quarantineCooldownLastSweep time.Time
	quarantineCooldownEvictions int64
	quarantineEvictionTimes     []time.Time // 最近 5 分钟淘汰时间（按时间升序，定期裁剪）
	quarantineLastEvictionAt    time.Time
)

// QuarantineCooldownEvictions 返回冷却缓存达到上限时提前淘汰仍有效冷却项的累计次数。
// 淘汰不等于文件系统已恢复，重试后若仍不支持原子移动会重新建立冷却。
func QuarantineCooldownEvictions() int64 {
	return atomic.LoadInt64(&quarantineCooldownEvictions)
}

// QuarantineCooldownStats 返回冷却缓存容量、当前有效冷却数量、最近 5 分钟淘汰次数与最近淘汰时间。
// 健康状态应依据"近期淘汰"判断，避免一次历史淘汰永久影响健康状态。
func QuarantineCooldownStats() (capacity, active int, recent5m int64, lastAt time.Time) {
	now := time.Now()
	quarantineCooldownMu.Lock()
	defer quarantineCooldownMu.Unlock()
	sweepQuarantineCooldownLocked(now)
	cutoff := now.Add(-quarantineEvictionRecentWindow)
	kept := quarantineEvictionTimes[:0]
	for _, t := range quarantineEvictionTimes {
		if !t.Before(cutoff) {
			kept = append(kept, t)
		}
	}
	quarantineEvictionTimes = kept
	active = len(quarantineCooldown)
	recent5m = int64(len(kept))
	lastAt = quarantineLastEvictionAt
	return quarantineCooldownMaxEntries, active, recent5m, lastAt
}

// sweepQuarantineCooldownLocked 清理过期文件系统冷却项，并限制缓存数量，避免长期运行
// 遇到大量挂载点/文件系统时无限增长。调用方需持有 quarantineCooldownMu。
func sweepQuarantineCooldownLocked(now time.Time) {
	for k, until := range quarantineCooldown {
		if !now.Before(until) {
			delete(quarantineCooldown, k)
		}
	}
	if quarantineCooldownLastSweep.IsZero() || now.Sub(quarantineCooldownLastSweep) >= quarantineCooldownSweepInterval {
		quarantineCooldownLastSweep = now
	}
	// 即使仍有活跃条目也限制上限：淘汰最早到期的文件系统（对应错误冷却最短），
	// 并累计淘汰次数与告警，绝不把缓存淘汰误认为文件系统已恢复。
	evicted := 0
	for len(quarantineCooldown) > quarantineCooldownMaxEntries {
		var oldestKey string
		var oldestUntil time.Time
		for k, until := range quarantineCooldown {
			if oldestKey == "" || until.Before(oldestUntil) {
				oldestKey, oldestUntil = k, until
			}
		}
		if now.Before(oldestUntil) {
			evicted++
		}
		delete(quarantineCooldown, oldestKey)
	}
	if evicted > 0 {
		atomic.AddInt64(&quarantineCooldownEvictions, int64(evicted))
		quarantineLastEvictionAt = now
		cutoff := now.Add(-quarantineEvictionRecentWindow)
		kept := quarantineEvictionTimes[:0]
		for _, t := range quarantineEvictionTimes {
			if !t.Before(cutoff) {
				kept = append(kept, t)
			}
		}
		for i := 0; i < evicted; i++ {
			kept = append(kept, now)
		}
		quarantineEvictionTimes = kept
	}
}

// QuarantineCooldownFSCount 返回当前处于冷却中的文件系统数量（含过期项清理）。
func QuarantineCooldownFSCount() int {
	quarantineCooldownMu.Lock()
	sweepQuarantineCooldownLocked(time.Now())
	n := len(quarantineCooldown)
	quarantineCooldownMu.Unlock()
	return n
}

func quarantineCooldownActive(dir string) bool {
	key := fsKeyFn(dir)
	now := time.Now()
	quarantineCooldownMu.Lock()
	sweepQuarantineCooldownLocked(now)
	until, ok := quarantineCooldown[key]
	quarantineCooldownMu.Unlock()
	return ok && now.Before(until)
}

func markQuarantineMoveError(dir, kind string) {
	key := fsKeyFn(dir)
	now := time.Now()
	quarantineCooldownMu.Lock()
	sweepQuarantineCooldownLocked(now)
	quarantineCooldown[key] = now.Add(moveErrCooldown(kind))
	quarantineCooldownMu.Unlock()
	if kind == moveErrUnsupported {
		atomic.AddInt64(&quarantineUnsupportedCount, 1)
	}
	v, _ := quarantineMoveErrCounts.LoadOrStore(kind, new(int64))
	if p, ok := v.(*int64); ok {
		atomic.AddInt64(p, 1)
	}
}

// resetQuarantineCooldowns 仅供测试清理冷却表。
func resetQuarantineCooldowns() {
	quarantineCooldownMu.Lock()
	quarantineCooldown = map[string]time.Time{}
	quarantineCooldownLastSweep = time.Time{}
	quarantineCooldownMu.Unlock()
	atomic.StoreInt64(&quarantineCooldownEvictions, 0)
	quarantineEvictionTimes = nil
	quarantineLastEvictionAt = time.Time{}
}

// 后台隔离 I/O 统计（供 ResourceManager 上报：哈希读取字节、耗时、移动次数）。
var (
	quarantineHashReadBytes  int64
	quarantineHashDurationMS int64
	quarantineMoveCount      int64
)

// QuarantineIOStats 返回隔离后台任务累计 I/O 统计。
func QuarantineIOStats() (hashReadBytes, hashDurationMS, moves int64) {
	return atomic.LoadInt64(&quarantineHashReadBytes), atomic.LoadInt64(&quarantineHashDurationMS), atomic.LoadInt64(&quarantineMoveCount)
}

// quarantineHashMaxBytes 隔离取证 SHA256 的单文件最大读取字节数：
// 损坏文件可能不受正常 WAL/spool 单文件上限约束，流式读取并设上限，避免大文件把 Agent 内存打满。
var quarantineHashMaxBytes int64 = 8 << 20

// quarantineSeq 隔离目标文件名冲突时的唯一序号（配合纳秒时间戳与存在性检查，不覆盖已有证据）。
var quarantineSeq uint64

// quarantineBudget 单轮隔离预算：限制每轮隔离文件数量与 SHA256 读取总字节，
// 启动扫描与运行期间隔离重试统一使用，避免一次建立索引/补发顺带处理几千个异常文件。
// Paused=true 表示当前资源模式暂停非紧急隔离（CRITICAL）：文件保留索引，恢复后继续。
type quarantineBudget struct {
	MaxFiles     int
	MaxHashBytes int64
	Paused       bool
	Files        int
	HashBytes    int64
}

func newQuarantineBudget(maxFiles int, maxHashBytes int64) *quarantineBudget {
	files, hash := quarantineModeScale(maxFiles, maxHashBytes)
	if files == 0 {
		return newPausedQuarantineBudget()
	}
	return &quarantineBudget{MaxFiles: files, MaxHashBytes: hash}
}

// newPausedQuarantineBudget 返回暂停态预算（资源 CRITICAL）。
func newPausedQuarantineBudget() *quarantineBudget {
	return &quarantineBudget{Paused: true}
}

// allowFile 本轮是否还允许执行下一个隔离操作。
func (b *quarantineBudget) allowFile() bool {
	if b == nil {
		return true
	}
	if b.Paused {
		return false
	}
	return b.MaxFiles <= 0 || b.Files < b.MaxFiles
}

// hashLimit 返回本次隔离允许读取用于计算 SHA256 的最大字节数：
// 剩余预算不足时返回较小值（0 表示跳过哈希并标记 sha256_incomplete，但仍移动隔离）。
func (b *quarantineBudget) hashLimit() int64 {
	if b == nil || b.MaxHashBytes <= 0 {
		return quarantineHashMaxBytes
	}
	if b.Paused {
		return 0
	}
	rem := b.MaxHashBytes - b.HashBytes
	if rem <= 0 {
		return 0
	}
	if quarantineHashMaxBytes > 0 && rem > quarantineHashMaxBytes {
		return quarantineHashMaxBytes
	}
	return rem
}

// spend 记录一次隔离操作的文件数与实际哈希读取字节（由调用方传入真实读取量）。
func (b *quarantineBudget) spend(hashReadBytes int64) {
	if b == nil {
		return
	}
	b.Files++
	if hashReadBytes > 0 {
		b.HashBytes += hashReadBytes
	}
}

// quarantineMeta 隔离记录：记录来源、原始文件名、大小、SHA256、发现时间与原因，便于人工恢复与离线取证。
type quarantineMeta struct {
	Source           string    `json:"source"` // wal / spool
	File             string    `json:"file"`
	QuarantinedAs    string    `json:"quarantined_as"`
	Size             int64     `json:"size"`
	SHA256           string    `json:"sha256,omitempty"`
	SHA256Incomplete bool      `json:"sha256_incomplete,omitempty"` // 超过单次哈希上限/非普通文件/预算耗尽/读取失败
	SHA256Reason     string    `json:"sha256_reason,omitempty"`     // 不完整原因：not_regular/file_replaced/permission/read_error/budget_exhausted/size_limit_exceeded
	SHA256Bytes      int64     `json:"sha256_bytes,omitempty"`      // 有效哈希字节数（参与完整 SHA256 的字节；不完整时为 0）
	SHA256ReadBytes  int64     `json:"sha256_read_bytes,omitempty"` // 实际读取字节数（用于核对哈希读取预算）
	SHA256DurationMS int64     `json:"sha256_duration_ms,omitempty"`
	FileType         string    `json:"file_type,omitempty"` // regular / symlink / other
	DiscoveredAt     time.Time `json:"discovered_at"`
	Reason           string    `json:"reason"`
}

// QuarantineResult 隔离结果。关键在于区分"文件是否已从原目录移走"：
//   - Moved=false 且 NotFound=false：原文件仍在原位置，调用方必须保留其索引/容量统计，后续重试隔离；
//   - Moved=true：文件已在 quarantine 目录（即使后续目录 fsync / meta 写入失败），
//     原路径已不存在，调用方应从原索引移除，同时通过 Err 上报持久化告警；
//   - NotFound=true：原文件已不存在（外部删除/并发删除），调用方应从索引移除并记录外部缺失，
//     不能算隔离成功，也不能当作正常 ACK。
type QuarantineResult struct {
	Moved         bool
	NotFound      bool
	Path          string
	HashReadBytes int64 // 本次隔离实际读取用于哈希的字节数（用于精确扣减轮次预算）
	Err           error
}

// 哈希不完整原因分类（写入隔离元数据 sha256_reason，便于区分"被替换/权限/读取错误/预算不足"）。
const (
	hashReasonNotRegular = "not_regular"
	hashReasonReplaced   = "file_replaced"
	hashReasonPermission = "permission"
	hashReasonReadError  = "read_error"
	hashReasonBudget     = "budget_exhausted"
	hashReasonSizeLimit  = "size_limit_exceeded"
)

// classifyHashFailure 将哈希失败错误分类为可上报的原因标签。
func classifyHashFailure(err error) string {
	if err == nil {
		return ""
	}
	if os.IsPermission(err) {
		return hashReasonPermission
	}
	if os.IsNotExist(err) || errors.Is(err, errNoAtomicMoveUnsupported) ||
		strings.Contains(err.Error(), "reparse point") || strings.Contains(err.Error(), "符号链接") {
		return hashReasonReplaced
	}
	return hashReasonReadError
}

// hashFileLimited 流式计算文件 SHA256，最多读取 maxBytes 字节（不再多读 1 字节，避免预算偏差）：
//   - 通过 O_NOFOLLOW+O_NONBLOCK（Unix）/ OPEN_REPARSE_POINT（Windows）打开并校验 fstat 为普通文件；
//   - 依据 fstat 的文件大小判断是否超过 maxBytes，超过时只读取 maxBytes 字节并标记 incomplete；
//   - 任何打开/Stat/读取失败均返回 incomplete=true、hash=""、validBytes=0，避免元数据误标为完整；
//   - 返回实际读取字节数 readBytes 与有效哈希字节数 validBytes（不完整时有效哈希为 0）。
//
// openNoFollowFn 安全打开文件实现（测试可注入"打开失败/文件被替换"故障）。
var openNoFollowFn = openNoFollow

// hashCopyFn 哈希读取拷贝实现（测试可注入"读取中途失败"故障）。
var hashCopyFn = io.Copy

func hashFileLimited(path string, maxBytes int64) (hash string, readBytes int64, validBytes int64, incomplete bool, err error) {
	f, err := openNoFollowFn(path)
	if err != nil {
		return "", 0, 0, true, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	fi, serr := f.Stat()
	if serr != nil {
		return "", 0, 0, true, serr
	}
	if !fi.Mode().IsRegular() {
		// 非普通文件（符号链接/设备/FIFO 等，或 Lstat 后被并发替换）：不读取内容，标记不完整。
		return "", 0, 0, true, nil
	}
	if maxBytes <= 0 {
		maxBytes = quarantineHashMaxBytes
	}
	if maxBytes <= 0 {
		return "", 0, 0, true, nil
	}
	if fi.Size() > maxBytes {
		incomplete = true
	}
	h := sha256.New()
	// 最多读取 maxBytes 字节：读取量精确等于预算上限，不产生 +1 统计偏差。
	n, err := hashCopyFn(h, io.LimitReader(f, maxBytes))
	readBytes = n
	if err != nil {
		return "", readBytes, 0, true, err
	}
	if incomplete {
		return "", readBytes, 0, true, nil
	}
	return hex.EncodeToString(h.Sum(nil)), readBytes, readBytes, false, nil
}

// uniqueQuarantinePath 在隔离目录中生成不存在的目标文件名：
// 使用 Lstat 检查（断开的符号链接也视为已存在，不会被当作空位覆盖）；
// 冲突时使用纳秒时间戳 + 原子序号并逐个检查；Stat 返回非 NotExist 错误时禁止继续移动。
func uniqueQuarantinePath(qdir, base string) (string, error) {
	// 目标名必须同时避开数据文件、.meta.json 与 .tmp 三类路径：
	// 历史隔离数据被人工删除但元数据仍在时，也不能复用同一名称覆盖旧元数据。
	pathFree := func(cand string) (bool, error) {
		for _, p := range []string{cand, cand + ".meta.json", cand + ".tmp"} {
			_, err := os.Lstat(p)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				// Lstat 返回非 NotExist 错误（权限/IO）：禁止继续 rename，避免覆盖或误判。
				return false, fmt.Errorf("检查隔离目标失败: %w", err)
			}
			return false, nil
		}
		return true, nil
	}
	dst := filepath.Join(qdir, base)
	free, err := pathFree(dst)
	if err != nil {
		return "", err
	}
	if free {
		return dst, nil
	}
	for i := 0; i < 16; i++ {
		seq := atomic.AddUint64(&quarantineSeq, 1)
		cand := filepath.Join(qdir, fmt.Sprintf("%s.%d.%d", base, time.Now().UnixNano(), seq))
		free, err := pathFree(cand)
		if err != nil {
			return "", err
		}
		if free {
			return cand, nil
		}
	}
	return "", errors.New("无法生成唯一隔离文件名")
}

// renameNoReplaceFn 原子 no-replace 移动实现（测试可注入"不支持原子移动"错误）。
var renameNoReplaceFn = renameNoReplace

// moveIntoQuarantine 以原子 no-replace 方式把源文件移入隔离目录：
// 目标在检查后被并发创建（EEXIST）时重新选择唯一名称重试，任何情况下都不覆盖已有隔离证据。
func moveIntoQuarantine(srcPath, qdir string) (string, error) {
	base := filepath.Base(srcPath)
	dst, err := uniqueQuarantinePath(qdir, base)
	if err != nil {
		return "", err
	}
	for i := 0; i < 8; i++ {
		if err := renameNoReplaceFn(srcPath, dst); err != nil {
			if os.IsExist(err) {
				dst, err = uniqueQuarantinePath(qdir, base)
				if err != nil {
					return "", err
				}
				continue
			}
			return "", fmt.Errorf("移入隔离目录失败: %w", err)
		}
		return dst, nil
	}
	return "", errors.New("无法生成唯一隔离文件名（多次目标冲突）")
}

// quarantineFile 统一 WAL / spool 的损坏文件隔离流程（绝不直接删除原始证据）：
//
//	Lstat 判断文件实际类型 → 创建 quarantine 目录 → 选择不冲突目标名 → 原子 no-replace rename
//	→ fsync 原目录 → fsync quarantine 目录 → 流式限量 SHA256（O_NOFOLLOW，不阻塞）
//	→ 写 meta.json（O_EXCL 临时文件 fsync + no-replace rename）→ fsync quarantine 目录
//
// 任何一步失败都尽量保持可恢复状态，返回 Moved 表示文件是否已移离原目录，NotFound 表示原文件已不存在，
// Err 汇总失败步骤。
func quarantineFile(source, srcPath, qdir, reason string, syncFn func(string) error) QuarantineResult {
	return quarantineFileLimit(source, srcPath, qdir, reason, syncFn, quarantineHashMaxBytes)
}

// quarantineFileLimit 同 quarantineFile，但允许调用方限制本次哈希读取的最大字节数（如每轮哈希预算）。
// 关键原则：**文件隔离优先于哈希取证**——先完成原子 no-replace 移动，再按剩余后台读取预算
// 决定哈希长度；哈希预算不足时缩短或跳过 SHA256 并标记 sha256_incomplete，绝不因此放弃隔离。
func quarantineFileLimit(source, srcPath, qdir, reason string, syncFn func(string) error, maxHash int64) QuarantineResult {
	if syncFn == nil {
		syncFn = syncDirFn
	}
	// 统一后台调度：在单锁内完成模式判定与条目/耗时预算检查与预留（哈希预算在移动后按需预留）。
	// CRITICAL 暂停非紧急隔离；PRESSURE 下受每轮目录条目与耗时预算约束。
	lease, ok := defaultBackground.Reserve(bgTaskQuarantine, 1, 0, estimateQuarantineMS)
	if !ok {
		return QuarantineResult{}
	}
	// 兜底：任何提前返回路径（失败/取消）都释放未结算的预留额度。
	defer lease.Release()
	start := time.Now()
	// 使用 Lstat 判断文件实际类型（不跟随符号链接）：符号链接只移动链接本身，
	// 绝不读取链接指向的目标内容；非普通文件（目录/FIFO/设备等）拒绝隔离并保留原文件。
	info, statErr := os.Lstat(srcPath)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return QuarantineResult{NotFound: true}
		}
		return QuarantineResult{Err: fmt.Errorf("隔离前读取文件状态失败: %w", statErr)}
	}
	fileType := "regular"
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		fileType = "symlink"
	case !info.Mode().IsRegular():
		return QuarantineResult{Err: fmt.Errorf("非普通文件（%s），拒绝隔离并保留原文件", info.Mode().Type().String())}
	}
	if err := os.MkdirAll(qdir, 0o755); err != nil {
		// 隔离目录不可用：原文件保留在原位置，Moved=false，由调用方保留索引后续重试。
		return QuarantineResult{Err: fmt.Errorf("创建隔离目录失败: %w", err)}
	}
	// 该文件系统处于隔离冷却（不支持原子移动/权限/只读/IO 错误）：跳过本次尝试，源文件保留并持续告警。
	if quarantineCooldownActive(qdir) {
		return QuarantineResult{}
	}
	dst, err := moveIntoQuarantine(srcPath, qdir)
	if err != nil {
		if kind := classifyMoveError(err); kind != "" && !errors.Is(err, os.ErrExist) {
			markQuarantineMoveError(qdir, kind)
		}
		// 移动失败：原文件仍在原位置（或目标冲突无法安全移动），不删除，Moved=false。
		return QuarantineResult{Err: err}
	}
	atomic.AddInt64(&quarantineMoveCount, 1)
	// rename 成功：原路径已不存在，后续无论 fsync/meta 是否失败都视为已移动（保留隔离文件并告警）。
	// 先按真实读取量/耗时结算后台任务预算，释放未用预留额度（条目已消耗）。
	hashStart := time.Now()
	var hash string
	var hashReadBytes, hashValidBytes int64
	var hashIncomplete bool
	var hashReason string
	var hashErr error
	defer func() { lease.Settle(hashReadBytes, time.Since(start)) }()
	res := QuarantineResult{Moved: true, Path: dst}
	var errs []error
	if err := syncFn(filepath.Dir(srcPath)); err != nil {
		errs = append(errs, fmt.Errorf("原目录 fsync 失败: %w", err))
	}
	if err := syncFn(qdir); err != nil {
		errs = append(errs, fmt.Errorf("隔离目录 fsync 失败: %w", err))
	}
	// 仅隔离时流式计算一次 SHA256（限量读取、O_NOFOLLOW）；哈希失败/超限不影响隔离结果，也不重新移动证据。
	// 符号链接只记录链接本身（不读取目标内容），统一标记哈希不完整。
	if fileType != "regular" || maxHash == 0 {
		// 非普通文件或调用方哈希预算已耗尽：仍移动隔离，但跳过哈希并标记不完整。
		hashIncomplete = true
		if fileType != "regular" {
			hashReason = hashReasonNotRegular
		} else {
			hashReason = hashReasonBudget
		}
	} else {
		if maxHash < 0 {
			maxHash = quarantineHashMaxBytes
		}
		// 移动已完成，再按需在单锁内预留真实可读取的哈希预算；
		// 预算不足时只缩短/跳过哈希，绝不回滚或放弃隔离。
		allowed := lease.ReserveRead(maxHash)
		if allowed <= 0 {
			hashIncomplete = true
			hashReason = hashReasonBudget
		} else {
			hash, hashReadBytes, hashValidBytes, hashIncomplete, hashErr = hashFileLimited(dst, allowed)
			switch {
			case hashErr != nil:
				hash = ""
				hashValidBytes = 0
				hashIncomplete = true
				hashReason = classifyHashFailure(hashErr)
			case hashIncomplete:
				if allowed < maxHash {
					hashReason = hashReasonBudget
				} else {
					hashReason = hashReasonSizeLimit
				}
			}
		}
	}
	hashDur := time.Since(hashStart).Milliseconds()
	if hashReadBytes > 0 {
		atomic.AddInt64(&quarantineHashReadBytes, hashReadBytes)
	}
	atomic.AddInt64(&quarantineHashDurationMS, hashDur)
	res.HashReadBytes = hashReadBytes
	if hashErr != nil {
		errs = append(errs, fmt.Errorf("读取隔离文件计算 SHA256 失败: %w", hashErr))
	}
	rec := quarantineMeta{
		Source:           source,
		File:             filepath.Base(srcPath),
		QuarantinedAs:    filepath.Base(dst),
		Size:             info.Size(),
		SHA256:           hash,
		SHA256Incomplete: hashIncomplete,
		SHA256Reason:     hashReason,
		SHA256Bytes:      hashValidBytes,
		SHA256ReadBytes:  hashReadBytes,
		SHA256DurationMS: hashDur,
		FileType:         fileType,
		DiscoveredAt:     time.Now().UTC(),
		Reason:           reason,
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		errs = append(errs, fmt.Errorf("序列化隔离元数据失败: %w", err))
		res.Err = errors.Join(errs...)
		return res
	}
	metaPath := dst + ".meta.json"
	writeMeta := func() error {
		seq := atomic.AddUint64(&quarantineSeq, 1)
		tmp := fmt.Sprintf("%s.%d.tmp", metaPath, seq)
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(b); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		// 元数据同样使用 no-replace 语义：已存在的 .meta.json 绝不覆盖；冲突时改用唯一名称。
		target := metaPath
		for attempt := 0; attempt < 8; attempt++ {
			if err := renameNoReplaceFn(tmp, target); err != nil {
				if os.IsExist(err) {
					seq := atomic.AddUint64(&quarantineSeq, 1)
					target = fmt.Sprintf("%s.%d.meta.json", dst, seq)
					continue
				}
				_ = os.Remove(tmp)
				return err
			}
			return nil
		}
		_ = os.Remove(tmp)
		return errors.New("隔离元数据目标名冲突，无法安全写入")
	}
	if err := writeMeta(); err != nil {
		errs = append(errs, fmt.Errorf("写入隔离元数据失败: %w", err))
	} else if err := syncFn(qdir); err != nil {
		errs = append(errs, fmt.Errorf("隔离元数据目录 fsync 失败: %w", err))
	}
	if len(errs) > 0 {
		res.Err = errors.Join(errs...)
	}
	return res
}
