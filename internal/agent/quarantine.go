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
	"sync/atomic"
	"time"
)

// errNoAtomicMoveUnsupported 当前平台/文件系统不支持原子 no-replace 移动（如不支持硬链接）。
// 此时宁可隔离失败保留源文件并告警，也不使用存在覆盖风险的 os.Rename。
var errNoAtomicMoveUnsupported = errors.New("文件系统不支持原子 no-replace 隔离移动")

// 隔离能力不可用时的冷却：避免每轮对同一批文件做无意义的磁盘重试，同时通过独立计数持续告警。
const quarantineUnsupportedCooldown = 5 * time.Minute

var (
	quarantineUnsupportedCount int64 // 累计检测到"原子 no-replace 不可用"次数
	quarantineUnsupportedUntil int64 // 冷却截止时间（unix nano）
)

// QuarantineAtomicMoveUnsupported 返回检测到当前文件系统不支持原子 no-replace 隔离移动的累计次数。
func QuarantineAtomicMoveUnsupported() int64 {
	return atomic.LoadInt64(&quarantineUnsupportedCount)
}

func quarantineUnsupportedActive() bool {
	return time.Now().UnixNano() < atomic.LoadInt64(&quarantineUnsupportedUntil)
}

func markQuarantineUnsupported() {
	atomic.AddInt64(&quarantineUnsupportedCount, 1)
	atomic.StoreInt64(&quarantineUnsupportedUntil, time.Now().Add(quarantineUnsupportedCooldown).UnixNano())
}

// quarantineHashMaxBytes 隔离取证 SHA256 的单文件最大读取字节数：
// 损坏文件可能不受正常 WAL/spool 单文件上限约束，流式读取并设上限，避免大文件把 Agent 内存打满。
var quarantineHashMaxBytes int64 = 8 << 20

// quarantineSeq 隔离目标文件名冲突时的唯一序号（配合纳秒时间戳与存在性检查，不覆盖已有证据）。
var quarantineSeq uint64

// quarantineBudget 单轮隔离预算：限制每轮隔离文件数量与 SHA256 读取总字节，
// 启动扫描与运行期间隔离重试统一使用，避免一次建立索引/补发顺带处理几千个异常文件。
type quarantineBudget struct {
	MaxFiles     int
	MaxHashBytes int64
	Files        int
	HashBytes    int64
}

func newQuarantineBudget(maxFiles int, maxHashBytes int64) *quarantineBudget {
	return &quarantineBudget{MaxFiles: maxFiles, MaxHashBytes: maxHashBytes}
}

// allowFile 本轮是否还允许执行下一个隔离操作。
func (b *quarantineBudget) allowFile() bool {
	if b == nil {
		return true
	}
	return b.MaxFiles <= 0 || b.Files < b.MaxFiles
}

// hashLimit 返回本次隔离允许读取用于计算 SHA256 的最大字节数：
// 剩余预算不足时返回较小值（0 表示跳过哈希并标记 sha256_incomplete，但仍移动隔离）。
func (b *quarantineBudget) hashLimit() int64 {
	if b == nil || b.MaxHashBytes <= 0 {
		return quarantineHashMaxBytes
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

// spend 记录一次隔离操作的消耗（文件数 + 哈希读取字节，按单文件上限封顶）。
func (b *quarantineBudget) spend(fileSize int64) {
	if b == nil {
		return
	}
	b.Files++
	cost := fileSize
	if cost < 0 {
		cost = 0
	}
	if quarantineHashMaxBytes > 0 && cost > quarantineHashMaxBytes {
		cost = quarantineHashMaxBytes
	}
	b.HashBytes += cost
}

// quarantineMeta 隔离记录：记录来源、原始文件名、大小、SHA256、发现时间与原因，便于人工恢复与离线取证。
type quarantineMeta struct {
	Source           string    `json:"source"` // wal / spool
	File             string    `json:"file"`
	QuarantinedAs    string    `json:"quarantined_as"`
	Size             int64     `json:"size"`
	SHA256           string    `json:"sha256,omitempty"`
	SHA256Incomplete bool      `json:"sha256_incomplete,omitempty"` // 超过单次哈希上限，仅计算了部分内容
	SHA256Bytes      int64     `json:"sha256_bytes,omitempty"`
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
	Moved    bool
	NotFound bool
	Path     string
	Err      error
}

// hashFileLimited 流式计算文件 SHA256，最多读取 quarantineHashMaxBytes 字节。
// 超过上限返回 incomplete=true（不阻塞隔离流程，不把整个文件读入内存）。
func hashFileLimited(path string, maxBytes int64) (hash string, readBytes int64, incomplete bool, err error) {
	// O_NOFOLLOW 打开并校验是普通文件：绝不通过符号链接读取目标内容，避免越权读取宿主机任意文件。
	f, err := openNoFollow(path)
	if err != nil {
		return "", 0, false, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	if fi, serr := f.Stat(); serr != nil {
		return "", 0, false, serr
	} else if !fi.Mode().IsRegular() {
		// 非普通文件（符号链接/设备/FIFO 等）：不读取内容，标记不完整。
		return "", 0, true, nil
	}
	if maxBytes <= 0 {
		maxBytes = quarantineHashMaxBytes
	}
	h := sha256.New()
	// 多读 1 字节用于判断是否超过上限。
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", n, false, err
	}
	if n > maxBytes {
		return "", maxBytes, true, nil
	}
	return hex.EncodeToString(h.Sum(nil)), n, false, nil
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
//	读取文件状态 → 创建 quarantine 目录 → 选择不冲突目标名 → rename 原文件 → fsync 原目录
//	→ fsync quarantine 目录 → 流式计算 SHA256（限量、不阻塞隔离）→ 写 meta.json（临时文件 fsync + 原子 rename）→ fsync quarantine 目录
//
// 任何一步失败都尽量保持可恢复状态，返回 Moved 表示文件是否已移离原目录，NotFound 表示原文件已不存在，
// Err 汇总失败步骤。
func quarantineFile(source, srcPath, qdir, reason string, syncFn func(string) error) QuarantineResult {
	return quarantineFileLimit(source, srcPath, qdir, reason, syncFn, quarantineHashMaxBytes)
}

// quarantineFileLimit 同 quarantineFile，但允许调用方限制本次哈希读取的最大字节数（如 WAL 重试的每轮哈希预算）。
func quarantineFileLimit(source, srcPath, qdir, reason string, syncFn func(string) error, maxHash int64) QuarantineResult {
	if syncFn == nil {
		syncFn = syncDirFn
	}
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
	// 文件系统不支持原子 no-replace 移动时进入冷却：不反复重试，源文件保留并持续告警。
	if quarantineUnsupportedActive() {
		return QuarantineResult{}
	}
	dst, err := moveIntoQuarantine(srcPath, qdir)
	if err != nil {
		if errors.Is(err, errNoAtomicMoveUnsupported) {
			markQuarantineUnsupported()
		}
		// 移动失败：原文件仍在原位置（或目标冲突无法安全移动），不删除，Moved=false。
		return QuarantineResult{Err: err}
	}
	// rename 成功：原路径已不存在，后续无论 fsync/meta 是否失败都视为已移动（保留隔离文件并告警）。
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
	hashStart := time.Now()
	var hash string
	var hashBytes int64
	var hashIncomplete bool
	var hashErr error
	if fileType != "regular" || maxHash == 0 {
		// 非普通文件或本轮哈希预算已耗尽：仍移动隔离，但跳过哈希并标记不完整。
		hashIncomplete = true
	} else {
		if maxHash < 0 {
			maxHash = quarantineHashMaxBytes
		}
		hash, hashBytes, hashIncomplete, hashErr = hashFileLimited(dst, maxHash)
	}
	hashDur := time.Since(hashStart).Milliseconds()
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
		SHA256Bytes:      hashBytes,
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
			if err := renameNoReplace(tmp, target); err != nil {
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
