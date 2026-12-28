package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// 本地 spool 磁盘容量保护参数（初始值，可按配置覆盖，需按生产实测调整）。
var (
	DefaultSpoolMaxBytes     int64 = 100 << 20          // 总容量上限 100MB
	DefaultSpoolMaxFileBytes int64 = 256 << 10          // 单文件上限 256KB
	DefaultSpoolMaxAge             = 7 * 24 * time.Hour // 普通事件保留期限 7 天
)

var (
	errSpoolFull   = errors.New("本地 spool 已达容量上限，普通事件未持久化")
	errSpoolTooBig = errors.New("单条上报超过 spool 单文件上限")
	spoolDropped   int64
)

// SpoolDropped 返回因磁盘容量保护未能持久化的事件数。
func SpoolDropped() int64 { return atomic.LoadInt64(&spoolDropped) }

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
	return spoolWriteBytes(dir, prefix, wrapped, highRisk, maxBytes)
}

func spoolWriteBytes(dir, prefix string, data []byte, highRisk bool, maxBytes int64) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if maxBytes <= 0 {
		maxBytes = DefaultSpoolMaxBytes
	}
	if int64(len(data)) > DefaultSpoolMaxFileBytes {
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
		if e.IsDir() {
			continue
		}
		// 启动恢复时清理上次崩溃遗留的临时文件。
		if strings.HasSuffix(e.Name(), ".tmp") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
			continue
		}
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		info, err := e.Info()
		if err != nil {
			continue
		}
		meta, _, ok := spoolRead(p)
		if !ok {
			// 完整性校验失败或元数据损坏：视为不可用并清理，避免重复上报损坏内容。
			atomic.AddInt64(&spoolDropped, 1)
			_ = os.Remove(p)
			continue
		}
		hr := isHighSeverity(meta.Severity) || (!meta.CreatedAt.IsZero() && strings.HasPrefix(e.Name(), "incident-"))
		if !hr && now.Sub(info.ModTime()) > DefaultSpoolMaxAge {
			_ = os.Remove(filepath.Join(dir, e.Name()))
			continue
		}
		files = append(files, spoolFile{
			path:     p,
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
		files = evictSpool(files, &total, maxBytes-int64(len(data)), false)
		if total+int64(len(data)) > maxBytes {
			atomic.AddInt64(&spoolDropped, 1)
			return "", fmt.Errorf("%w（当前 %d/%d 字节，高危事件已优先保留）", errSpoolFull, total, maxBytes)
		}
	} else if total+int64(len(data)) > maxBytes {
		// 新事件是高危事件：先淘汰普通文件，仍不足才淘汰最旧高危文件。
		// 磁盘耗尽时高危事件也可能无法保存，此时通过 spool_dropped_total 显式告警。
		files = evictSpool(files, &total, maxBytes-int64(len(data)), false)
		files = evictSpool(files, &total, maxBytes-int64(len(data)), true)
		if total+int64(len(data)) > maxBytes {
			atomic.AddInt64(&spoolDropped, 1)
			return "", fmt.Errorf("%w（高危事件亦无法持久化，当前 %d/%d 字节）", errSpoolFull, total, maxBytes)
		}
	}

	path := filepath.Join(dir, fmt.Sprintf("%s%d.json", prefix, now.UnixNano()))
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
	syncDir(dir)
	return path, nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// spoolRead 读取并校验 spool 文件，返回结构化元数据与原始 payload。
// 兼容旧版裸 JSON；payload_hash 不匹配时判定为损坏。
func spoolRead(path string) (spoolMetadata, []byte, bool) {
	data, err := os.ReadFile(path)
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
	// 旧版裸 JSON：从内容推断严重度，不依赖文件名。
	sev, eventID := inferSeverity(data)
	return spoolMetadata{
		EventID:   eventID,
		Severity:  sev,
		CreatedAt: time.Now().UTC(),
	}, data, true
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
