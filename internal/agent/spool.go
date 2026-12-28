package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// 本地 spool 磁盘容量保护参数（初始值，需按生产实测调整）。
const (
	DefaultSpoolMaxBytes     = 100 << 20          // 总容量上限 100MB
	DefaultSpoolMaxFileBytes = 256 << 10          // 单文件上限 256KB
	DefaultSpoolMaxAge       = 7 * 24 * time.Hour // 普通事件保留期限 7 天
)

var (
	errSpoolFull   = errors.New("本地 spool 已达容量上限，普通事件未持久化")
	errSpoolTooBig = errors.New("单条上报超过 spool 单文件上限")
	spoolDropped   int64
)

// SpoolDropped 返回因磁盘容量保护未能持久化的事件数。
func SpoolDropped() int64 { return atomic.LoadInt64(&spoolDropped) }

type spoolFile struct {
	path     string
	size     int64
	modTime  time.Time
	highRisk bool
}

// spoolWrite 原子写入暂存文件并强制执行总量、单文件、保留期上限。
// 高危事件（incident / Critical / High）优先保留；容量不足时先淘汰普通旧文件，
// 仍不足时淘汰最旧高危文件并记录丢失计数，绝不静默无限增长占用业务磁盘。
func spoolWrite(dir, prefix string, data []byte, highRisk bool, maxBytes int64) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if maxBytes <= 0 {
		maxBytes = DefaultSpoolMaxBytes
	}
	if len(data) > DefaultSpoolMaxFileBytes {
		atomic.AddInt64(&spoolDropped, 1)
		return "", fmt.Errorf("%w: %d > %d", errSpoolTooBig, len(data), DefaultSpoolMaxFileBytes)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	now := time.Now()
	var files []spoolFile
	var total int64
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		hr := strings.HasPrefix(e.Name(), "incident-")
		if !hr && now.Sub(info.ModTime()) > DefaultSpoolMaxAge {
			_ = os.Remove(filepath.Join(dir, e.Name()))
			continue
		}
		files = append(files, spoolFile{
			path:     filepath.Join(dir, e.Name()),
			size:     info.Size(),
			modTime:  info.ModTime(),
			highRisk: hr,
		})
		total += info.Size()
	}

	// 单条数据已超过总容量上限：直接拒绝，避免先删除旧文件仍无法写入。
	if int64(len(data)) > maxBytes {
		atomic.AddInt64(&spoolDropped, 1)
		return "", fmt.Errorf("%w（单条 %d 字节超过 spool 总上限 %d）", errSpoolFull, len(data), maxBytes)
	}
	// 容量不足时按「普通优先、最旧优先」淘汰。
	if total+int64(len(data)) > maxBytes && !highRisk {
		// 新事件是普通事件：先清理过期普通文件腾空间，不淘汰高危事件。
		files = evictSpool(files, &total, maxBytes-int64(len(data)), false)
		if total+int64(len(data)) > maxBytes {
			atomic.AddInt64(&spoolDropped, 1)
			return "", fmt.Errorf("%w（当前 %d/%d 字节，高危事件已优先保留）", errSpoolFull, total, maxBytes)
		}
	} else if total+int64(len(data)) > maxBytes {
		// 新事件是高危事件：先淘汰普通文件，仍不足才淘汰最旧高危文件。
		files = evictSpool(files, &total, maxBytes-int64(len(data)), false)
		files = evictSpool(files, &total, maxBytes-int64(len(data)), true)
	}

	path := filepath.Join(dir, fmt.Sprintf("%s%d.json", prefix, now.UnixNano()))
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return path, nil
}

func evictSpool(files []spoolFile, total *int64, target int64, highRisk bool) []spoolFile {
	var candidates []int
	for i, f := range files {
		if f.highRisk == highRisk {
			candidates = append(candidates, i)
		}
	}
	sort.Slice(candidates, func(a, b int) bool {
		return files[candidates[a]].modTime.Before(files[candidates[b]].modTime)
	})
	var kept []spoolFile
	removed := map[int]bool{}
	for _, idx := range candidates {
		if *total <= target {
			break
		}
		if err := os.Remove(files[idx].path); err == nil {
			*total -= files[idx].size
			removed[idx] = true
			atomic.AddInt64(&spoolDropped, 1)
		}
	}
	for i, f := range files {
		if !removed[i] {
			kept = append(kept, f)
		}
	}
	return kept
}
