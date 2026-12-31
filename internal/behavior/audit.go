package behavior

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// Auditd 日志解析：把 /var/log/audit/audit.log 中按 msg=audit(ts:seq) 聚合的
// SYSCALL / EXECVE / PATH / CWD / SOCKADDR 记录还原为统一的 ExecEvent / FileEvent / NetEvent。
// 纯 Go 标准库实现，不依赖 auditd 工具；无 auditd 时由上层自动降级。

// auditPathInfo 保存 audit PATH 记录的路径与文件身份（dev/inode）。
// dev/inode 用于区分"同一路径被删除后重建"的不同文件，缺失时为 0，不视为已确认身份。
type auditPathInfo struct {
	name  string
	dev   uint64
	inode uint64
}

// auditEntry 一条 audit 事件（同一 msg=audit(ts:seq) 的多条记录合并）。
type auditEntry struct {
	ts          time.Time
	seq         string
	order       int
	typ         string
	fields      map[string]string
	paths       []auditPathInfo
	saddr       string
	args        []string
	argc        int
	success     bool
	pid         int
	ppid        int
	uid         int
	euid        int
	auid        string // 登录 UID（audit SYSCALL auid），与进程 uid 分离
	ses         string // 审计会话（audit SYSCALL ses）
	exit        int
	exe         string
	key         string
	cwd         string
	eoe         bool      // 已收到 EOE（end of event）结束标记
	firstSeen   time.Time // 首次进入组装缓存的时间（离线回放旧日志时避免按 ts 立即超时）
	startOffset int64     // 该事件第一条记录开始处的日志绝对偏移，用于 WAL 失败时不越过该事件提交游标
	endOffset   int64     // 该事件最后一条记录结束处的日志绝对偏移，用于按事件提交游标
	status      string    // 输出时标记的完整性：complete / unverified / expired（空=旧解析路径按 complete 处理）
}

// 事件完整性状态（task: 不完整事件不得伪装成完整事件）。
const (
	CompletenessComplete   = "complete"   // 收到 EOE 结束标记，事件记录完整
	CompletenessUnverified = "unverified" // 日志未启用 EOE，无法确认记录是否完整（沿用旧行为输出）
	CompletenessExpired    = "expired"    // 等待 EOE 超时，按不完整事件输出并计数
)

func (e *auditEntry) completeness() string {
	if e.status != "" {
		return e.status
	}
	return CompletenessComplete
}

// 跨读取批次的 audit 事件组装缓存上限与 TTL 默认值（可配置）。
const (
	auditAssemblyMaxPending = 256
	auditAssemblyMaxEmitted = 4096
	auditAssemblyTTL        = 30 * time.Second
)

// AuditAssemblyConfig 跨批次组装与增量读取参数。
type AuditAssemblyConfig struct {
	MaxPending      int
	MaxEmitted      int
	PendingTTL      time.Duration
	MaxBytesPerPoll int64
}

// DefaultAuditAssemblyConfig 返回默认配置：单轮读取 1MB、pending 256、emitted 4096、TTL 30s。
func DefaultAuditAssemblyConfig() AuditAssemblyConfig {
	return AuditAssemblyConfig{
		MaxPending:      auditAssemblyMaxPending,
		MaxEmitted:      auditAssemblyMaxEmitted,
		PendingTTL:      auditAssemblyTTL,
		MaxBytesPerPoll: 1 << 20,
	}
}

// Normalized 返回补齐默认值后的配置。
func (c AuditAssemblyConfig) Normalized() AuditAssemblyConfig { return c.normalized() }

func (c AuditAssemblyConfig) normalized() AuditAssemblyConfig {
	d := DefaultAuditAssemblyConfig()
	if c.MaxPending <= 0 {
		c.MaxPending = d.MaxPending
	}
	if c.MaxEmitted <= 0 {
		c.MaxEmitted = d.MaxEmitted
	}
	if c.PendingTTL <= 0 {
		c.PendingTTL = d.PendingTTL
	}
	if c.MaxBytesPerPoll <= 0 {
		c.MaxBytesPerPoll = d.MaxBytesPerPoll
	}
	return c
}

// AuditAssemblyStats 组装缓存的丢失/不完整统计（不静默丢弃）。
type AuditAssemblyStats struct {
	EvictedPending int64 // 达到上限被淘汰的未完成事件
	ExpiredPending int64 // 超过 TTL 被判定为不完整的事件
	SkippedLines   int64 // 超长行/无法解析行跳过的数量
	SkippedBytes   int64 // 超长行跳过的字节数
}

// 常见 audit 架构标识（audit 记录中的 arch= 字段，十六进制小写）。
const (
	archX8664   = "c000003e"
	archI386    = "40000003"
	archAArch64 = "c00000b7"
)

// 各架构下关注的 syscall 编号 → 规范名称。
// 说明：不同架构 syscall 编号不同，必须按 arch 查表；未知架构/编号计入 Unsupported，不静默忽略。
var auditArchTables = map[string]map[string]string{
	archX8664: {
		"59": "execve", "322": "execveat",
		"2": "open", "257": "openat", "437": "openat2",
		"42": "connect", "43": "accept", "288": "accept4", "49": "bind",
		"87": "unlink", "263": "unlinkat",
		"82": "rename", "264": "renameat", "316": "renameat2",
		"90": "chmod", "91": "fchmod", "268": "fchmodat",
	},
	archI386: {
		"11": "execve", "358": "execveat",
		"5": "open", "295": "openat", "437": "openat2",
		"362": "connect", "361": "accept", "364": "accept4", "359": "bind",
		"10": "unlink", "301": "unlinkat",
		"38": "rename", "302": "renameat", "353": "renameat2",
		"15": "chmod", "94": "fchmod", "306": "fchmodat",
	},
	archAArch64: {
		"221": "execve", "281": "execveat",
		"56": "openat", "437": "openat2",
		"203": "connect", "202": "accept", "242": "accept4", "200": "bind",
		"35": "unlinkat",
		"38": "renameat", "276": "renameat2",
		"52": "fchmod", "53": "fchmodat",
	},
}

// knownSyscallNames 解析器支持的规范 syscall 名称集合。
var knownSyscallNames = map[string]bool{
	"execve": true, "execveat": true,
	"open": true, "openat": true, "openat2": true,
	"connect": true, "accept": true, "accept4": true, "bind": true,
	"unlink": true, "unlinkat": true,
	"rename": true, "renameat": true, "renameat2": true,
	"chmod": true, "fchmod": true, "fchmodat": true,
}

// AuditStats 解析统计：未知架构/未知 syscall 等无法解析的记录数（不静默忽略）。
type AuditStats struct {
	Unsupported        int
	UnsupportedSamples []string
}

// resolveAuditSyscall 按 arch 解析 syscall 名称；未知架构/编号返回 ok=false。
func resolveAuditSyscall(e *auditEntry) (name string, ok bool) {
	raw := strings.TrimSpace(e.fields["syscall"])
	if raw == "" {
		return "", false
	}
	// 某些配置下 audit 直接输出名称（syscall=execve）。
	if _, err := strconv.Atoi(raw); err != nil {
		n := strings.ToLower(raw)
		if knownSyscallNames[n] {
			return n, true
		}
		return "", false
	}
	arch := strings.ToLower(strings.TrimSpace(e.fields["arch"]))
	table, hasArch := auditArchTables[arch]
	if !hasArch {
		return "", false
	}
	n, ok := table[raw]
	return n, ok
}

// ParseAuditLog 解析一段 audit.log 内容，返回执行、文件、网络三类事件。
func ParseAuditLog(data []byte) (execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent) {
	execs, files, nets, _ = ParseAuditLogWithStats(data)
	return
}

// ParseAuditLogWithStats 同 ParseAuditLog，额外返回无法解析的记录统计。
func ParseAuditLogWithStats(data []byte) (execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent, stats AuditStats) {
	return convertAuditEntries(parseAuditEntries(string(data)))
}

func convertAuditEntries(entries []*auditEntry) (execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent, stats AuditStats) {
	execs, files, nets, _, _, stats = convertAuditEntriesWithOffsets(entries, 0)
	return
}

// convertAuditEntriesWithOffsets 转换事件并记录每个 EventID 在日志中的起始/结束偏移。
func convertAuditEntriesWithOffsets(entries []*auditEntry, baseOffset int64) (execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent, offsets, starts map[string]int64, stats AuditStats) {
	offsets = map[string]int64{}
	starts = map[string]int64{}
	for _, e := range entries {
		end := baseOffset + e.endOffset
		if e.endOffset <= 0 || end < baseOffset {
			end = baseOffset
		}
		start := baseOffset + e.startOffset
		if start < baseOffset || start > end {
			start = end
		}
		record := func(id string) {
			offsets[id] = end
			starts[id] = start
		}
		sys, ok := resolveAuditSyscall(e)
		if !ok {
			if e.fields["syscall"] != "" {
				stats.Unsupported++
				if len(stats.UnsupportedSamples) < 10 {
					stats.UnsupportedSamples = append(stats.UnsupportedSamples,
						fmt.Sprintf("arch=%s syscall=%s", e.fields["arch"], e.fields["syscall"]))
				}
			}
			continue
		}
		switch sys {
		case "execve", "execveat":
			if ev, ok := e.toExecEvent(sys); ok {
				execs = append(execs, ev)
				record(ev.EventID)
			}
		case "open", "openat", "openat2":
			if ev, ok := e.toOpenEvent(sys); ok {
				files = append(files, ev)
				record(ev.EventID)
			}
		case "unlink", "unlinkat":
			if ev, ok := e.toFileEvent(sys, "unlink"); ok {
				files = append(files, ev)
				record(ev.EventID)
			}
		case "rename", "renameat", "renameat2":
			if ev, ok := e.toRenameEvent(sys); ok {
				files = append(files, ev)
				record(ev.EventID)
			}
		case "chmod", "fchmod", "fchmodat":
			if ev, ok := e.toFileEvent(sys, "chmod"); ok {
				files = append(files, ev)
				record(ev.EventID)
			}
		case "connect", "accept", "accept4", "bind":
			if ev, ok := e.toNetEvent(sys); ok {
				nets = append(nets, ev)
				record(ev.EventID)
			}
		}
	}
	return
}

// parseAuditEntries 把多行日志按 (ts, seq) 聚合成条目，保持首次出现顺序。
func parseAuditEntries(content string) []*auditEntry {
	byKey := map[string]*auditEntry{}
	var list []*auditEntry
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		typ := lineField(line, "type")
		if typ == "" {
			continue
		}
		ts, seq, rest, ok := parseAuditMsg(line)
		if !ok {
			continue
		}
		k := seq + ":" + ts.Format("2006-01-02T15:04:05")
		e := byKey[k]
		if e == nil {
			e = &auditEntry{ts: ts, seq: seq, order: len(list), fields: map[string]string{}}
			byKey[k] = e
			list = append(list, e)
		}
		switch typ {
		case "SYSCALL":
			e.typ = "SYSCALL"
			fields := parseAuditKV(rest)
			for kk, vv := range fields {
				e.fields[kk] = vv
			}
			e.pid, _ = strconv.Atoi(e.fields["pid"])
			e.ppid, _ = strconv.Atoi(e.fields["ppid"])
			e.uid, _ = strconv.Atoi(e.fields["uid"])
			e.euid, _ = strconv.Atoi(e.fields["euid"])
			e.auid, e.ses = auditLoginFields(e.fields)
			e.exit, _ = strconv.Atoi(e.fields["exit"])
			e.success = e.fields["success"] == "yes"
			e.exe = e.fields["exe"]
			e.key = e.fields["key"]
		case "EXECVE":
			fields := parseAuditKV(rest)
			e.argc, _ = strconv.Atoi(fields["argc"])
			for i := 0; i < e.argc; i++ {
				v := fields["a"+strconv.Itoa(i)]
				e.args = append(e.args, decodeAuditValue(v))
			}
		case "PATH":
			fields := parseAuditKV(rest)
			e.paths = append(e.paths, parseAuditPath(fields))
		case "CWD":
			fields := parseAuditKV(rest)
			e.cwd = decodeAuditValue(fields["cwd"])
		case "SOCKADDR":
			fields := parseAuditKV(rest)
			e.saddr = fields["saddr"]
		}
	}
	return list
}

// parseAuditEntriesIncremental 按 (ts, seq) 跨读取批次组装 audit 事件。
// 一个 audit 事件由多条记录组成（SYSCALL/PATH/CWD/EXECVE/EOE），可能被 2MB 读取边界
// 或日志轮转拆分为多次 Poll；pending 缓存跨批保留未完整事件，emitted 防止重复输出。
func parseAuditEntriesIncremental(content string, offsets []int64, pending map[string]*auditEntry, emitted map[string]time.Time, seenEOE *bool, cfg AuditAssemblyConfig, stats *AuditAssemblyStats, now time.Time) []*auditEntry {
	cfg = cfg.normalized()
	lines := strings.Split(content, "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		typ := lineField(line, "type")
		if typ == "" {
			if stats != nil {
				stats.SkippedLines++
			}
			continue
		}
		ts, seq, rest, ok := parseAuditMsg(line)
		if !ok {
			if stats != nil {
				stats.SkippedLines++
			}
			continue
		}
		startOffset := int64(0)
		endOffset := int64(0)
		if i < len(offsets) {
			startOffset = offsets[i]
			endOffset = offsets[i] + int64(len(raw)) + 1 // 含换行符
		}
		k := seq + ":" + ts.Format("2006-01-02T15:04:05")
		if _, done := emitted[k]; done {
			continue
		}
		e := pending[k]
		if e == nil {
			if len(pending) >= cfg.MaxPending {
				if stats != nil {
					stats.EvictedPending++
				}
				// 有界缓存已满：淘汰最旧未完成事件（计为不完整，不静默丢弃）。
				oldestKey, oldestAt := "", time.Time{}
				for pk, pe := range pending {
					if oldestKey == "" || pe.firstSeen.Before(oldestAt) {
						oldestKey, oldestAt = pk, pe.firstSeen
					}
				}
				if oldestKey != "" {
					delete(pending, oldestKey)
				}
			}
			e = &auditEntry{ts: ts, seq: seq, fields: map[string]string{}, firstSeen: now, startOffset: startOffset}
			pending[k] = e
		}
		if startOffset < e.startOffset {
			e.startOffset = startOffset
		}
		if endOffset > e.endOffset {
			e.endOffset = endOffset
		}
		switch typ {
		case "EOE":
			e.eoe = true
			*seenEOE = true
		case "SYSCALL":
			e.typ = "SYSCALL"
			fields := parseAuditKV(rest)
			for kk, vv := range fields {
				e.fields[kk] = vv
			}
			e.pid, _ = strconv.Atoi(e.fields["pid"])
			e.ppid, _ = strconv.Atoi(e.fields["ppid"])
			e.uid, _ = strconv.Atoi(e.fields["uid"])
			e.euid, _ = strconv.Atoi(e.fields["euid"])
			e.auid, e.ses = auditLoginFields(e.fields)
			e.exit, _ = strconv.Atoi(e.fields["exit"])
			e.success = e.fields["success"] == "yes"
			e.exe = e.fields["exe"]
			e.key = e.fields["key"]
		case "EXECVE":
			fields := parseAuditKV(rest)
			e.argc, _ = strconv.Atoi(fields["argc"])
			for i := 0; i < e.argc; i++ {
				v := fields["a"+strconv.Itoa(i)]
				e.args = append(e.args, decodeAuditValue(v))
			}
		case "PATH":
			fields := parseAuditKV(rest)
			e.paths = append(e.paths, parseAuditPath(fields))
		case "CWD":
			fields := parseAuditKV(rest)
			e.cwd = decodeAuditValue(fields["cwd"])
		case "SOCKADDR":
			fields := parseAuditKV(rest)
			e.saddr = fields["saddr"]
		}
	}
	// 输出已完整（EOE 到达）、日志不含 EOE 或超 TTL 的组装事件；
	// 超 TTL 仍未收到 EOE 的事件按不完整输出，并计入统计（不静默丢弃）。
	var out []*auditEntry
	for k, e := range pending {
		expired := *seenEOE && !e.eoe && now.Sub(e.firstSeen) > cfg.PendingTTL
		if expired && stats != nil {
			stats.ExpiredPending++
		}
		if !*seenEOE || e.eoe || expired {
			switch {
			case expired:
				e.status = CompletenessExpired
			case e.eoe:
				e.status = CompletenessComplete
			default:
				e.status = CompletenessUnverified
			}
			out = append(out, e)
			delete(pending, k)
			emitted[k] = now
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].ts.Equal(out[j].ts) {
			return out[i].ts.Before(out[j].ts)
		}
		return out[i].seq < out[j].seq
	})
	pruneAuditCache(pending, cfg.MaxPending, cfg.PendingTTL, now, stats)
	pruneAuditCacheTime(emitted, cfg.MaxEmitted, cfg.PendingTTL, now)
	return out
}

func pruneAuditCache(cache map[string]*auditEntry, max int, ttl time.Duration, now time.Time, stats *AuditAssemblyStats) {
	_ = ttl
	_ = now
	for len(cache) > max {
		var oldest string
		var at time.Time
		for k, e := range cache {
			if oldest == "" || e.firstSeen.Before(at) {
				oldest, at = k, e.firstSeen
			}
		}
		delete(cache, oldest)
		if stats != nil {
			stats.EvictedPending++
		}
	}
}

func pruneAuditCacheTime(cache map[string]time.Time, max int, ttl time.Duration, now time.Time) {
	for k, at := range cache {
		if now.Sub(at) > ttl {
			delete(cache, k)
		}
	}
	for len(cache) > max {
		var oldest string
		var at time.Time
		for k, v := range cache {
			if oldest == "" || v.Before(at) {
				oldest, at = k, v
			}
		}
		delete(cache, oldest)
	}
}

// lineField 提取行首的 key=value（如 type=SYSCALL）。
func lineField(line, key string) string {
	prefix := key + "="
	idx := strings.Index(line, prefix)
	if idx < 0 || (idx > 0 && line[idx-1] != ' ') {
		return ""
	}
	rest := line[idx+len(prefix):]
	end := strings.IndexAny(rest, " \t")
	if end < 0 {
		return rest
	}
	return rest[:end]
}

// parseAuditMsg 解析 msg=audit(1700000000.123:456): 后的时间戳、序号与剩余字段。
func parseAuditMsg(line string) (ts time.Time, seq, rest string, ok bool) {
	i := strings.Index(line, "msg=audit(")
	if i < 0 {
		return time.Time{}, "", "", false
	}
	rest = line[i+len("msg=audit("):]
	j := strings.Index(rest, ")")
	if j < 0 {
		return time.Time{}, "", "", false
	}
	head := rest[:j]
	rest = strings.TrimSpace(rest[j+1:])
	rest = strings.TrimPrefix(rest, ":")
	rest = strings.TrimSpace(rest)
	parts := strings.SplitN(head, ":", 2)
	if len(parts) != 2 {
		return time.Time{}, "", "", false
	}
	secFloat, err := strconv.ParseFloat(parts[0], 64)
	if err != nil {
		return time.Time{}, "", "", false
	}
	sec := int64(secFloat)
	nsec := int64((secFloat - float64(sec)) * 1e9)
	return time.Unix(sec, nsec), parts[1], rest, true
}

// parseAuditKV 解析 audit 的 key=value 字段（值可带双引号、可含空格）。
// parseAuditPath 从 PATH 记录中提取路径与 dev/inode 文件身份。
func parseAuditPath(fields map[string]string) auditPathInfo {
	inode, _ := strconv.ParseUint(fields["inode"], 10, 64)
	return auditPathInfo{
		name:  decodeAuditValue(fields["name"]),
		dev:   parseAuditDev(fields["dev"]),
		inode: inode,
	}
}

// parseAuditDev 解析 audit 的 dev=major:minor（十六进制）形式，作为稳定的设备身份。
func parseAuditDev(raw string) uint64 {
	parts := strings.Split(raw, ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return 0
	}
	hi, err1 := strconv.ParseUint(parts[0], 16, 32)
	lo, err2 := strconv.ParseUint(parts[1], 16, 32)
	if err1 != nil || err2 != nil {
		return 0
	}
	return hi<<32 | lo
}

func parseAuditKV(s string) map[string]string {
	out := map[string]string{}
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		eq := strings.IndexByte(s[i:], '=')
		if eq < 0 {
			break
		}
		key := strings.TrimSpace(s[i : i+eq])
		if strings.ContainsAny(key, " \"") {
			sp := strings.IndexAny(s[i:], " \t")
			if sp < 0 {
				break
			}
			i += sp + 1
			continue
		}
		i += eq + 1
		var val string
		if i < n && (s[i] == '"' || s[i] == '\'') {
			q := s[i]
			i++
			start := i
			for i < n && s[i] != q {
				i++
			}
			val = s[start:i]
			if i < n {
				i++
			}
		} else {
			start := i
			for i < n && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			val = s[start:i]
		}
		out[key] = val
	}
	return out
}

// decodeAuditValue audit 对含特殊字符的参数/路径用十六进制编码，这里做还原。
func decodeAuditValue(v string) string {
	if v == "" {
		return ""
	}
	if len(v) >= 2 && len(v)%2 == 0 && isHexString(v) {
		if b, err := hex.DecodeString(v); err == nil {
			printable := true
			for _, c := range b {
				if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
					printable = false
					break
				}
			}
			if printable {
				return string(b)
			}
		}
	}
	return v
}

func isHexString(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// auditLoginFields 提取登录 UID 与审计会话；过滤 audit 的"未设置"哨兵值，
// 避免把 4294967295（auid=-1）误认为真实登录身份。
func auditLoginFields(fields map[string]string) (auid, ses string) {
	auid = strings.TrimSpace(fields["auid"])
	switch auid {
	case "", "4294967295", "-1", "unset", "?":
		auid = ""
	}
	ses = strings.TrimSpace(fields["ses"])
	switch ses {
	case "", "4294967295", "-1", "unset", "?":
		ses = ""
	}
	return auid, ses
}

// procKey 返回 audit 日志中的进程身份；audit 记录不含 StartTime，
// 因此初始标记 Incomplete，需由 EnrichProcessKeys 从 /proc/<pid>/stat 补齐后才视为已确认身份。
func (e *auditEntry) procKey() model.ProcessKey {
	return model.ProcessKey{PID: e.pid, Incomplete: true}
}

func (e *auditEntry) comm() string {
	base := e.exe
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	return base
}

// auditEventID 基于 audit 身份生成事件唯一 ID：arch + 时间戳 + 序列号 + syscall + 对象。
// 同一进程同一毫秒内连续多个操作因 seq/对象不同而不会碰撞；与"事件指纹"（相似行为识别）分离。
func auditEventID(kind string, e *auditEntry, sys, object string) string {
	seed := fmt.Sprintf("audit|%s|%s|%s|%d|%d|%s|%s|%s", kind, e.fields["arch"], e.seq, e.ts.UnixNano(), e.pid, sys, e.key, object)
	return "aud-" + shortHash(seed)
}

func (e *auditEntry) toExecEvent(sys string) (model.ExecEvent, bool) {
	if e.pid <= 0 {
		return model.ExecEvent{}, false
	}
	cmd := strings.Join(e.args, " ")
	if cmd == "" {
		cmd = e.exe
	}
	ev := model.ExecEvent{
		EventID:      auditEventID("exec", e, sys, cmd),
		Time:         e.ts,
		Proc:         e.procKey(),
		PPID:         e.ppid,
		UID:          e.uid,
		EUID:         e.euid,
		LoginUID:     e.auid,
		SessionID:    e.ses,
		Comm:         e.comm(),
		Exe:          e.exe,
		Cmdline:      Redact(cmd),
		Cwd:          e.cwd,
		Source:       "auditd",
		TimeSource:   "audit_ts",
		Completeness: e.completeness(),
		ExitCode:     -1,
	}
	if e.success {
		ev.ExitCode = e.exit
	}
	return ev, true
}

func (e *auditEntry) toOpenEvent(sys string) (model.FileEvent, bool) {
	if len(e.paths) == 0 {
		return model.FileEvent{}, false
	}
	meta := e.paths[0]
	switch sys {
	case "open", "openat":
		flags := int64(0)
		if sys == "open" {
			// open(pathname, flags)：a1 = flags（十六进制）
			flags, _ = strconv.ParseInt(e.fields["a1"], 16, 64)
		} else {
			// openat(dirfd, pathname, flags, mode)：a2 = flags（十六进制）
			flags, _ = strconv.ParseInt(e.fields["a2"], 16, 64)
		}
		// O_WRONLY(1) | O_RDWR(2) | O_CREAT(64) | O_TRUNC(512)
		if flags&(1|2|64|512) == 0 {
			return model.FileEvent{}, false // 只读打开不产生文件事件
		}
		op := "open_write"
		if flags&64 != 0 {
			op = "create"
		}
		return e.fileEvent(meta, "", op, sys), true
	case "openat2":
		// openat2 的打开标志在 struct open_how 指针里，audit 不直接给出；
		// 无法确定是否写入时标记为 unknown，交由规则层忽略（不产生高危告警）。
		return e.fileEvent(meta, "", "unknown", sys), true
	}
	return model.FileEvent{}, false
}

func (e *auditEntry) toFileEvent(sys, op string) (model.FileEvent, bool) {
	if len(e.paths) == 0 {
		return model.FileEvent{}, false
	}
	return e.fileEvent(e.paths[0], "", op, sys), true
}

func (e *auditEntry) toRenameEvent(sys string) (model.FileEvent, bool) {
	if len(e.paths) < 2 {
		return model.FileEvent{}, false
	}
	oldMeta := e.paths[0]
	newMeta := e.paths[1]
	if newMeta.name == "" {
		return model.FileEvent{}, false
	}
	return e.fileEvent(newMeta, oldMeta.name, "rename", sys), true
}

func (e *auditEntry) fileEvent(meta auditPathInfo, oldPath, op, sys string) model.FileEvent {
	path := meta.name
	if path != "" && !strings.HasPrefix(path, "/") && e.cwd != "" {
		path = strings.TrimRight(e.cwd, "/") + "/" + path
	}
	if oldPath != "" && !strings.HasPrefix(oldPath, "/") && e.cwd != "" {
		oldPath = strings.TrimRight(e.cwd, "/") + "/" + oldPath
	}
	ev := model.FileEvent{
		Time:         e.ts,
		Proc:         e.procKey(),
		PPID:         e.ppid,
		UID:          e.uid,
		LoginUID:     e.auid,
		SessionID:    e.ses,
		Exe:          e.exe,
		Comm:         e.comm(),
		Path:         path,
		Operation:    op,
		Success:      e.success,
		OldPath:      oldPath,
		Dev:          meta.dev,
		Inode:        meta.inode,
		Source:       "auditd",
		TimeSource:   "audit_ts",
		Completeness: e.completeness(),
	}
	ev.EventID = auditEventID("file", e, sys, op+"|"+oldPath+"|"+path)
	return ev
}

// toNetEvent 处理 connect（出站）、accept/accept4（入站）、bind（监听）。
func (e *auditEntry) toNetEvent(sys string) (model.NetEvent, bool) {
	if e.pid <= 0 || e.saddr == "" {
		return model.NetEvent{}, false
	}
	family, ip, port, ok := parseSockaddr(e.saddr)
	if !ok || family == 0 {
		return model.NetEvent{}, false
	}
	ev := model.NetEvent{
		Time:         e.ts,
		Proc:         e.procKey(),
		PPID:         e.ppid,
		LoginUID:     e.auid,
		SessionID:    e.ses,
		Exe:          e.exe,
		Comm:         e.comm(),
		Proto:        "tcp",
		Success:      e.success,
		Source:       "auditd",
		TimeSource:   "audit_ts",
		Completeness: e.completeness(),
	}
	if family == 10 {
		ev.Proto = "tcp6"
	}
	switch sys {
	case "connect":
		ev.Direction = "outbound"
		ev.RemoteIP, ev.RemotePort = ip, port
		ev.FD, _ = strconv.Atoi(e.fields["a0"])
		if e.success {
			ev.State = "established"
		} else {
			ev.State = "failed"
		}
	case "accept", "accept4":
		ev.Direction = "inbound"
		ev.RemoteIP, ev.RemotePort = ip, port
		ev.FD = e.exit // accept 返回的新 fd 在 exit 中
		if e.success && ev.FD < 0 {
			ev.FD = 0
		}
		if e.success {
			ev.State = "established"
		} else {
			ev.State = "failed"
		}
	case "bind":
		ev.Direction = "listen"
		ev.LocalIP, ev.LocalPort = ip, port
		ev.FD, _ = strconv.Atoi(e.fields["a0"])
		if e.success {
			ev.State = "listen"
		} else {
			ev.State = "failed"
		}
	default:
		return model.NetEvent{}, false
	}
	ev.EventID = auditEventID("net", e, sys, fmt.Sprintf("%s|%s:%d|%s:%d|%d", ev.Direction, ev.LocalIP, ev.LocalPort, ev.RemoteIP, ev.RemotePort, ev.FD))
	return ev, true
}

// parseSockaddr 解析 audit SOCKADDR 的十六进制串（sockaddr_in / sockaddr_in6）。
func parseSockaddr(saddr string) (family int, ip string, port int, ok bool) {
	saddr = strings.TrimPrefix(strings.TrimSpace(saddr), "0x")
	b, err := hex.DecodeString(saddr)
	if err != nil || len(b) < 8 {
		return 0, "", 0, false
	}
	family = int(b[0]) | int(b[1])<<8
	switch family {
	case 2: // AF_INET: family(2) port(2) addr(4)
		if len(b) < 8 {
			return 0, "", 0, false
		}
		port = int(b[2])<<8 | int(b[3])
		ip = net.IPv4(b[4], b[5], b[6], b[7]).String()
		return family, ip, port, true
	case 10: // AF_INET6: family(2) port(2) flowinfo(4) addr(16) scope(4)
		if len(b) < 24 {
			return 0, "", 0, false
		}
		port = int(b[2])<<8 | int(b[3])
		ip = net.IP(b[8:24]).String()
		return family, ip, port, true
	}
	return family, "", 0, false
}

// ---------------- 增量读取 audit.log（Agent 用，持久化游标 + 轮转处理） ----------------

// auditCursor 持久化读取游标（文件身份 + 偏移），用于 Agent 重启后续读、避免监控空窗。
// Rotations 保存尚未补读完的轮转旧文件队列（按从旧到新顺序），支持多轮补读与崩溃续读。
type auditCursor struct {
	Path      string           `json:"path"`
	Dev       uint64           `json:"dev"`
	Ino       uint64           `json:"ino"`
	Offset    int64            `json:"offset"`
	Size      int64            `json:"size,omitempty"`
	UpdatedAt int64            `json:"updated_at"`
	Rotations []auditRotCursor `json:"rotations,omitempty"`
}

// auditRotCursor 轮转旧文件的持久化补读进度。
type auditRotCursor struct {
	Path   string `json:"path"`
	Dev    uint64 `json:"dev"`
	Ino    uint64 `json:"ino"`
	Offset int64  `json:"offset"`
	Size   int64  `json:"size,omitempty"`
}

// auditRotFile 轮转旧文件的内存补读状态；路径可因后续轮转变化而按 dev/ino 重新解析。
type auditRotFile struct {
	Path    string
	Dev     uint64
	Ino     uint64
	Offset  int64 // 已确认读取偏移
	ReadPos int64 // 本轮读取位置
	Size    int64 // 最近已知文件大小
}

const auditDefaultMaxBytesPerPoll = 1 << 20 // 单轮读取上限 1MB，避免日志积压时一次性分配大量内存

// AuditTailer 增量读取 audit.log：持久化游标、inode 轮转检测、单轮读取上限、未知架构统计。
type AuditTailer struct {
	Path            string
	StatePath       string // 游标持久化路径；为空表示仅内存（不跨重启）
	MaxBytesPerPoll int64
	Assembly        AuditAssemblyConfig

	offset        int64 // 已确认（Commit）偏移
	readPos       int64 // 本轮读取位置（Poll 推进，Commit 后落盘）
	dev, ino      uint64
	seen          bool
	unsupported   int64
	lostBytes     int64
	lastGap       bool
	committed     bool
	pending       map[string]*auditEntry // 跨读取批次组装未完整事件（轮转时保留）
	emitted       map[string]time.Time   // 已输出事件键，防止跨批重复
	seenEOE       bool                   // 日志中是否出现 EOE 结束标记
	eventOffsets  map[string]int64       // EventID -> 事件结束偏移，支持按事件部分提交游标
	eventStarts   map[string]int64       // EventID -> 事件起始偏移，WAL 失败时游标不得越过该事件
	assemblyStats AuditAssemblyStats
	lastSize      int64           // 活动文件最近已知大小（轮转缺失时估算缺口）
	rot           []*auditRotFile // 轮转旧文件待补读队列（从旧到新，全部读完后才读新文件）
	batchRot      *auditRotFile   // 本轮 Poll 读取的轮转旧文件（CommitUpTo 作用于该文件）
	gapEvents     int64           // 轮转旧文件缺失导致的缺口事件数
}

// NewAuditTailer 创建仅内存游标的增量读取器（测试/临时用）。
func NewAuditTailer(path string) *AuditTailer {
	return NewAuditTailerWithConfig(path, DefaultAuditAssemblyConfig())
}

// NewPersistentAuditTailer 创建带持久化游标的增量读取器（Agent 用）。
func NewPersistentAuditTailer(path, statePath string) *AuditTailer {
	return NewPersistentAuditTailerWithConfig(path, statePath, DefaultAuditAssemblyConfig())
}

// NewAuditTailerWithConfig 创建可配置组装/读取上限的增量读取器。
func NewAuditTailerWithConfig(path string, cfg AuditAssemblyConfig) *AuditTailer {
	cfg = cfg.normalized()
	return &AuditTailer{Path: path, MaxBytesPerPoll: cfg.MaxBytesPerPoll, Assembly: cfg}
}

// NewPersistentAuditTailerWithConfig 创建带持久化游标与可配置上限的增量读取器。
func NewPersistentAuditTailerWithConfig(path, statePath string, cfg AuditAssemblyConfig) *AuditTailer {
	t := NewAuditTailerWithConfig(path, cfg)
	t.StatePath = statePath
	return t
}

// CommittedOffset 返回当前已确认的日志偏移（读取轮转旧文件时为该旧文件的已确认偏移）。
func (t *AuditTailer) CommittedOffset() int64 {
	if t == nil {
		return 0
	}
	if t.batchRot != nil {
		return t.batchRot.Offset
	}
	return t.offset
}

// ReadOffset 返回本轮 Poll 已读取到的日志偏移（尚未全部 Commit）。
func (t *AuditTailer) ReadOffset() int64 {
	if t == nil {
		return 0
	}
	if t.batchRot != nil {
		return t.batchRot.ReadPos
	}
	return t.readPos
}

// CommitUpTo 仅确认到指定偏移（用于部分事件持久化成功时，不提前提交失败事件之后的游标）。
// 游标先原子落盘成功后才推进内存偏移；落盘失败返回错误且不推进，调用方不得视为提交成功。
// 若本轮读取的是轮转旧文件，则推进该旧文件的偏移并持久化到游标的 rotations 队列。
func (t *AuditTailer) CommitUpTo(off int64) error {
	if t == nil {
		return nil
	}
	if r := t.batchRot; r != nil {
		if off < r.Offset {
			return nil
		}
		if off > r.ReadPos {
			off = r.ReadPos
		}
		old := r.Offset
		r.Offset = off
		if err := t.saveCursor(t.offset, t.dev, t.ino); err != nil {
			r.Offset = old
			return err
		}
		if r.Size >= 0 && r.Offset >= r.Size {
			// 旧文件已读完并提交：从队列移除（batchRot 保留到下一轮 Poll 供偏移查询）。
			for i, x := range t.rot {
				if x == r {
					t.rot = append(t.rot[:i], t.rot[i+1:]...)
					break
				}
			}
		}
		return nil
	}
	if off < t.offset {
		return nil
	}
	if off > t.readPos {
		off = t.readPos
	}
	if err := t.saveCursor(off, t.dev, t.ino); err != nil {
		return err
	}
	t.offset = off
	return nil
}

// EventOffsets 返回本轮输出事件对应的日志结束偏移（EventID -> offset）。
func (t *AuditTailer) EventOffsets() map[string]int64 {
	if t == nil {
		return nil
	}
	out := make(map[string]int64, len(t.eventOffsets))
	for k, v := range t.eventOffsets {
		out[k] = v
	}
	return out
}

// EventStartOffsets 返回本轮输出事件对应的日志起始偏移（EventID -> offset）。
// 高危事件 WAL 持久化失败时，游标最多提交到该事件的起始偏移，确保下轮重读而非跳过。
func (t *AuditTailer) EventStartOffsets() map[string]int64 {
	if t == nil {
		return nil
	}
	out := make(map[string]int64, len(t.eventStarts))
	for k, v := range t.eventStarts {
		out[k] = v
	}
	return out
}

// AssemblyStats 返回跨批组装的淘汰/超时/跳行统计。
func (t *AuditTailer) AssemblyStats() AuditAssemblyStats {
	if t == nil {
		return AuditAssemblyStats{}
	}
	return t.assemblyStats
}

// PendingCount 返回当前尚未完成的跨批事件数量。
func (t *AuditTailer) PendingCount() int {
	if t == nil {
		return 0
	}
	return len(t.pending)
}

// Available 判断日志文件是否存在可读。
func (t *AuditTailer) Available() bool {
	if t == nil || t.Path == "" {
		return false
	}
	_, err := os.Stat(t.Path)
	return err == nil
}

// Unsupported 返回无法解析（未知架构/未知 syscall）的记录数。
func (t *AuditTailer) Unsupported() int64 {
	if t == nil {
		return 0
	}
	return t.unsupported
}

// LostBytes 返回因轮转文件缺失/不可读导致的可能丢失字节数。
func (t *AuditTailer) LostBytes() int64 {
	if t == nil {
		return 0
	}
	return t.lostBytes
}

// GapEvents 返回轮转旧文件缺失导致的缺口事件数（旧文件已不存在时显式计数）。
func (t *AuditTailer) GapEvents() int64 {
	if t == nil {
		return 0
	}
	return t.gapEvents
}

func (t *AuditTailer) loadCursor() (auditCursor, bool) {
	if t.StatePath == "" {
		return auditCursor{}, false
	}
	data, err := os.ReadFile(t.StatePath)
	if err != nil {
		return auditCursor{}, false
	}
	var c auditCursor
	if err := json.Unmarshal(data, &c); err != nil || c.Path != t.Path {
		return auditCursor{}, false
	}
	return c, true
}

// saveCursor 原子持久化游标：临时文件写入 → fsync → rename → 父目录 fsync；
// 任何一步失败都返回错误，绝不静默吞掉（游标丢失会导致重启后重复/遗漏采集）。
func (t *AuditTailer) saveCursor(off int64, dev, ino uint64) error {
	if t.StatePath == "" {
		return nil
	}
	c := auditCursor{Path: t.Path, Dev: dev, Ino: ino, Offset: off, Size: t.lastSize, UpdatedAt: time.Now().UnixNano()}
	for _, r := range t.rot {
		if r.Size >= 0 && r.Offset >= r.Size {
			continue // 已读完并提交的旧文件无需持久化
		}
		c.Rotations = append(c.Rotations, auditRotCursor{Path: r.Path, Dev: r.Dev, Ino: r.Ino, Offset: r.Offset, Size: r.Size})
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Dir(t.StatePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := t.StatePath + ".tmp"
	fh, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := fh.Write(data); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := fh.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, t.StatePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDirPath(dir)
	return nil
}

// Commit 确认本轮已解析事件已进入持久化队列/状态后推进并落盘游标。
// 崩溃时未 Commit 的日志会在下次启动被重读，由 EventID（含 audit seq）幂等去重。
// 游标持久化失败返回错误，调用方必须感知（不得把未落盘当作成功）。
func (t *AuditTailer) Commit() error {
	if t == nil {
		return nil
	}
	return t.CommitUpTo(t.ReadOffset())
}

// enqueueRot 将轮转旧文件加入补读队列（去重；已读完的不入队）。
func (t *AuditTailer) enqueueRot(path string, dev, ino uint64, offset, size int64) {
	if offset < 0 {
		offset = 0
	}
	if size >= 0 && offset >= size {
		return
	}
	for _, r := range t.rot {
		if (dev != 0 || ino != 0) && r.Dev == dev && r.Ino == ino {
			return
		}
		if path != "" && r.Path == path {
			return
		}
	}
	t.rot = append(t.rot, &auditRotFile{Path: path, Dev: dev, Ino: ino, Offset: offset, ReadPos: offset, Size: size})
}

// resolveRotFile 解析轮转旧文件当前路径与大小：优先使用记录的路径，若因后续轮转改名则按 dev/ino 扫描目录重新定位。
func (t *AuditTailer) resolveRotFile(r *auditRotFile) (string, int64, bool) {
	try := func(p string) (int64, bool) {
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			return 0, false
		}
		if r.Dev == 0 && r.Ino == 0 {
			return fi.Size(), true
		}
		d, ino := fileIdentity(fi)
		if d == r.Dev && ino == r.Ino {
			return fi.Size(), true
		}
		return 0, false
	}
	if r.Path != "" {
		if sz, ok := try(r.Path); ok {
			return r.Path, sz, true
		}
	}
	if r.Dev == 0 && r.Ino == 0 {
		return "", 0, false
	}
	dir := filepath.Dir(t.Path)
	base := filepath.Base(t.Path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", 0, false
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || name == base || !strings.HasPrefix(name, base) {
			continue
		}
		p := filepath.Join(dir, name)
		if sz, ok := try(p); ok {
			r.Path = p
			return p, sz, true
		}
	}
	return "", 0, false
}

// handleActiveRotation 处理活动日志 inode 变化：把旧活动文件（以及期间连续轮转产生的中间文件）
// 按从旧到新顺序加入补读队列，并把活动文件切换到新 inode 从头读取。
func (t *AuditTailer) handleActiveRotation(newDev, newIno uint64, newSize int64) {
	oldDev, oldIno, oldOffset, oldSize := t.dev, t.ino, t.offset, t.lastSize
	if oldDev != 0 || oldIno != 0 {
		type cand struct {
			path string
			dev  uint64
			ino  uint64
			size int64
			mod  time.Time
		}
		dir := filepath.Dir(t.Path)
		base := filepath.Base(t.Path)
		var list []cand
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				name := e.Name()
				if e.IsDir() || name == base || !strings.HasPrefix(name, base) {
					continue
				}
				p := filepath.Join(dir, name)
				fi, err := os.Stat(p)
				if err != nil || fi.IsDir() {
					continue
				}
				d, ino := fileIdentity(fi)
				if d == newDev && ino == newIno {
					continue
				}
				list = append(list, cand{path: p, dev: d, ino: ino, size: fi.Size(), mod: fi.ModTime()})
			}
		}
		sort.Slice(list, func(i, j int) bool {
			if !list[i].mod.Equal(list[j].mod) {
				return list[i].mod.Before(list[j].mod)
			}
			return list[i].path < list[j].path
		})
		idx := -1
		for i, c := range list {
			if c.dev == oldDev && c.ino == oldIno {
				idx = i
				break
			}
		}
		if idx >= 0 {
			for i := idx; i < len(list); i++ {
				c := list[i]
				off := int64(0)
				if i == idx {
					off = oldOffset
				}
				t.enqueueRot(c.path, c.dev, c.ino, off, c.size)
			}
		} else {
			// 旧文件已不存在（被删除/压缩）：明确记录缺口与丢失字节，不把未读完当作正常完成。
			rem := oldSize - oldOffset
			if rem <= 0 {
				rem = 1
			}
			t.lostBytes += rem
			t.gapEvents++
			t.lastGap = true
		}
	}
	t.dev, t.ino = newDev, newIno
	t.offset, t.readPos = 0, 0
	t.lastSize = newSize
}

// pollRotatedChunk 从轮转旧文件队列头部读取一块（受 MaxBytesPerPoll 限制）。
// 旧文件未全部读完前不读取新活动文件；每次 Poll 只推进一个旧文件的一块，支持多轮补读。
func (t *AuditTailer) pollRotatedChunk() (execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent, err error) {
	for len(t.rot) > 0 {
		r := t.rot[0]
		path, size, ok := t.resolveRotFile(r)
		if !ok {
			rem := r.Size - r.Offset
			if rem <= 0 {
				rem = 1
			}
			t.lostBytes += rem
			t.gapEvents++
			t.lastGap = true
			t.rot = t.rot[1:]
			if t.batchRot == r {
				t.batchRot = nil
			}
			continue
		}
		r.Path, r.Size = path, size
		if r.Offset < 0 {
			r.Offset = 0
		}
		if r.ReadPos < r.Offset || r.ReadPos > size {
			r.ReadPos = r.Offset
		}
		if r.Offset >= size {
			t.batchRot = r
			return nil, nil, nil, nil
		}
		n := size - r.ReadPos
		if n > t.MaxBytesPerPoll {
			n = t.MaxBytesPerPoll
		}
		f, oerr := os.Open(path)
		if oerr != nil {
			// 文件仍存在但无法打开（权限/IO 错误）：记录缺口并跳过，避免同一轮内无限重试。
			rem := r.Size - r.Offset
			if rem <= 0 {
				rem = 1
			}
			t.lostBytes += rem
			t.gapEvents++
			t.lastGap = true
			t.rot = t.rot[1:]
			if t.batchRot == r {
				t.batchRot = nil
			}
			continue
		}
		buf := make([]byte, n)
		m, rerr := f.ReadAt(buf, r.ReadPos)
		_ = f.Close()
		if rerr != nil && rerr != io.EOF {
			return nil, nil, nil, rerr
		}
		buf = buf[:m]
		if m == 0 {
			t.batchRot = r
			return nil, nil, nil, nil
		}
		lastNL := bytes.LastIndexByte(buf, '\n')
		var consumed []byte
		if lastNL < 0 {
			if r.ReadPos+int64(m) < size {
				// 单行超过读取上限：跳到下一个换行并统计丢失字节/行数。
				r.ReadPos += int64(m)
				skipped := t.skipRotToNewline(path, r.ReadPos, size)
				r.ReadPos += skipped
				t.lostBytes += skipped
				t.assemblyStats.SkippedLines++
				t.assemblyStats.SkippedBytes += skipped
				t.batchRot = r
				return nil, nil, nil, nil
			}
			// 轮转文件已关闭且剩余内容无换行：按尾行消费，避免永久停滞。
			consumed = buf[:m]
		} else {
			consumed = buf[:lastNL+1]
		}
		baseOffset := r.ReadPos
		r.ReadPos += int64(len(consumed))
		t.batchRot = r
		ex, fi2, ne, _ := t.parseAndCount(consumed, baseOffset)
		return ex, fi2, ne, nil
	}
	return nil, nil, nil, nil
}

// skipRotToNewline 在轮转旧文件中从 pos 跳过超长行到下一个换行之后，返回跳过的字节数。
func (t *AuditTailer) skipRotToNewline(path string, pos, size int64) int64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	var skipped int64
	buf := make([]byte, 4096)
	for pos < size {
		n := size - pos
		if n > int64(len(buf)) {
			n = int64(len(buf))
		}
		m, _ := f.ReadAt(buf[:n], pos)
		if m <= 0 {
			return skipped
		}
		if i := bytes.IndexByte(buf[:m], '\n'); i >= 0 {
			return skipped + int64(i) + 1
		}
		pos += int64(m)
		skipped += int64(m)
	}
	return skipped
}

// Poll 读取自上次以来的新增完整行并解析事件。
// 首次运行（无持久化游标）：从当前末尾开始，不回放历史日志（避免首次安装告警风暴），并记录初始游标；
// 之后的重启：从持久化游标续读，Agent 停机期间产生的事件会被补采；
// 检测到 inode 变化（日志轮转）：旧文件剩余尾部按块多轮补读，全部读完后才切换到新文件。
func (t *AuditTailer) Poll() (execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent, err error) {
	if t == nil || t.Path == "" {
		return nil, nil, nil, errors.New("audit tailer not configured")
	}
	if t.MaxBytesPerPoll <= 0 {
		t.MaxBytesPerPoll = DefaultAuditAssemblyConfig().MaxBytesPerPoll
	}
	if t.seen {
		// 上一轮存在未提交读取：活动文件或轮转旧文件都从已确认偏移重新读取未确认尾部。
		if t.batchRot != nil {
			found := false
			for _, r := range t.rot {
				if r == t.batchRot {
					found = true
					break
				}
			}
			if !found {
				t.batchRot = nil
			}
		}
		if t.batchRot != nil {
			if t.batchRot.Offset < t.batchRot.ReadPos {
				t.batchRot.ReadPos = t.batchRot.Offset
			}
		} else if t.offset < t.readPos {
			t.readPos = t.offset
		}
	}
	for len(t.rot) > 0 && t.rot[0].Size >= 0 && t.rot[0].Offset >= t.rot[0].Size {
		t.rot = t.rot[1:]
	}
	// 每轮重建事件偏移索引，避免跨轮无界增长。
	t.eventOffsets = map[string]int64{}
	t.eventStarts = map[string]int64{}
	f, err := os.Open(t.Path)
	if err != nil {
		return nil, nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, nil, err
	}
	dev, ino := fileIdentity(fi)
	size := fi.Size()

	if !t.seen {
		t.seen = true
		if cur, ok := t.loadCursor(); ok {
			for _, rc := range cur.Rotations {
				t.enqueueRot(rc.Path, rc.Dev, rc.Ino, rc.Offset, rc.Size)
			}
			if cur.Dev == dev && cur.Ino == ino && cur.Offset <= size {
				// 同一文件：从持久化游标续读（补采停机期间事件）。
				t.dev, t.ino = dev, ino
				t.offset, t.readPos = cur.Offset, cur.Offset
				t.lastSize = size
			} else {
				// 停机期间发生轮转：先恢复未读完的旧文件队列，再把原活动文件按 dev/ino 补入队列。
				t.dev, t.ino = cur.Dev, cur.Ino
				t.offset, t.readPos = cur.Offset, cur.Offset
				t.lastSize = cur.Size
				t.handleActiveRotation(dev, ino, size)
			}
		} else {
			// 首次安装：从末尾开始，只建立初始游标；游标落盘失败必须返回错误。
			t.dev, t.ino = dev, ino
			t.offset, t.readPos = size, size
			t.lastSize = size
			if cerr := t.saveCursor(t.offset, t.dev, t.ino); cerr != nil {
				return nil, nil, nil, fmt.Errorf("保存初始 audit 游标失败: %w", cerr)
			}
			return nil, nil, nil, nil
		}
	} else if dev != t.dev || ino != t.ino {
		// 运行期间日志轮转：旧活动文件（及中间轮转文件）进入补读队列，新文件从头读取。
		t.handleActiveRotation(dev, ino, size)
	} else {
		t.lastSize = size
	}

	// 旧文件未读完之前不读取新活动文件（多轮 Poll 逐块补读）。
	if len(t.rot) > 0 {
		return t.pollRotatedChunk()
	}
	if t.batchRot != nil {
		t.batchRot = nil
	}
	if t.readPos > size {
		// 文件被截断但 inode 未变：从头读取。
		t.readPos = 0
		t.offset = 0
	}
	if size == t.readPos {
		return nil, nil, nil, nil
	}
	n := size - t.readPos
	if n > t.MaxBytesPerPoll {
		n = t.MaxBytesPerPoll
	}
	buf := make([]byte, n)
	if _, err := f.Seek(t.readPos, io.SeekStart); err != nil {
		return nil, nil, nil, err
	}
	m, rerr := io.ReadFull(f, buf)
	if rerr != nil && rerr != io.ErrUnexpectedEOF {
		return nil, nil, nil, rerr
	}
	buf = buf[:m]
	lastNL := bytes.LastIndexByte(buf, '\n')
	if lastNL < 0 {
		if t.readPos+int64(m) < size {
			// 单行超过读取上限：跳到下一个换行并统计丢失字节/行数，避免卡死或静默丢弃。
			t.readPos += int64(m)
			skipped := t.skipToNewline(f, size)
			t.lostBytes += skipped
			t.assemblyStats.SkippedLines++
			t.assemblyStats.SkippedBytes += skipped
			return nil, nil, nil, nil
		}
		// 末尾半行尚未写完，留待下次。
		return nil, nil, nil, nil
	}
	consumed := buf[:lastNL+1]
	baseOffset := t.readPos
	t.readPos += int64(len(consumed))
	ex, fi2, ne, _ := t.parseAndCount(consumed, baseOffset)
	return ex, fi2, ne, nil
}

func (t *AuditTailer) parseAndCount(data []byte, baseOffset int64) (execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent, stats AuditStats) {
	if t.pending == nil {
		t.pending = map[string]*auditEntry{}
	}
	if t.emitted == nil {
		t.emitted = map[string]time.Time{}
	}
	if t.eventOffsets == nil {
		t.eventOffsets = map[string]int64{}
	}
	if t.eventStarts == nil {
		t.eventStarts = map[string]int64{}
	}
	offsets := make([]int64, 0, bytes.Count(data, []byte{'\n'})+1)
	for off := int64(0); off < int64(len(data)); {
		offsets = append(offsets, baseOffset+off)
		idx := bytes.IndexByte(data[off:], '\n')
		if idx < 0 {
			break
		}
		off += int64(idx) + 1
	}
	entries := parseAuditEntriesIncremental(string(data), offsets, t.pending, t.emitted, &t.seenEOE, t.Assembly, &t.assemblyStats, time.Now())
	var offs, starts map[string]int64
	// 增量解析得到的 entry 偏移已是绝对日志偏移，这里 baseOffset 传 0 避免重复叠加。
	execs, files, nets, offs, starts, stats = convertAuditEntriesWithOffsets(entries, 0)
	for k, v := range offs {
		t.eventOffsets[k] = v
	}
	for k, v := range starts {
		t.eventStarts[k] = v
	}
	t.unsupported += int64(stats.Unsupported)
	return
}

// skipToNewline 丢弃超长行，前进到下一个换行之后，返回跳过的字节数。
func (t *AuditTailer) skipToNewline(f *os.File, size int64) int64 {
	var skipped int64
	buf := make([]byte, 4096)
	for t.readPos < size {
		n := size - t.readPos
		if n > int64(len(buf)) {
			n = int64(len(buf))
		}
		m, _ := f.ReadAt(buf[:n], t.readPos)
		if m <= 0 {
			return skipped
		}
		if i := bytes.IndexByte(buf[:m], '\n'); i >= 0 {
			t.readPos += int64(i) + 1
			skipped += int64(i) + 1
			return skipped
		}
		t.readPos += int64(m)
		skipped += int64(m)
	}
	return skipped
}

// EvaluateExecEvent 对一条 auditd 执行事件套用行为规则（父子链规则 + 新进程规则）。
// 父进程信息优先从 root 的 /proc/<ppid> 读取；父进程已退出时仅凭命令行特征判断。
func EvaluateExecEvent(ev model.ExecEvent, root *fsutil.Root, hostID string) []model.BehaviorEvent {
	if ev.Proc.PID <= 0 || ev.Comm == "" {
		return nil
	}
	p := Proc{
		PID:                ev.Proc.PID,
		PPID:               ev.PPID,
		Comm:               ev.Comm,
		Cmdline:            ev.Cmdline,
		Exe:                ev.Exe,
		Cwd:                ev.Cwd,
		UID:                ev.UID,
		EUID:               ev.EUID,
		StartTime:          ev.Proc.StartTime,
		IdentityIncomplete: ev.Proc.Incomplete,
		Container:          ev.Container,
	}
	snap := &Snapshot{At: ev.Time, Procs: map[int]Proc{p.PID: p}}
	if p.PPID > 0 && p.PPID != p.PID {
		if root != nil {
			if parent, ok := readProcBrief(root, p.PPID); ok {
				snap.Procs[parent.PID] = parent
			}
		}
	}
	var out *model.BehaviorEvent
	if ce := evalChain(snap, p, ev.Time); ce != nil {
		out = ce
	} else if ne := evalNewProc(snap, p, ev.Time); ne != nil {
		out = ne
	}
	if out == nil {
		return nil
	}
	out.Source = "auditd"
	out.Completeness = ev.Completeness
	if ev.TimeSource != "" {
		out.TimeSource = ev.TimeSource
	} else {
		out.TimeSource = "audit_ts"
	}
	if ev.EventID != "" {
		out.EventID = ev.EventID
	}
	if loginUID := sanitizeAuditUID(ev.LoginUID); loginUID != "" {
		out.Evidence = append(out.Evidence, model.Evidence{Kind: "login_uid", Value: loginUID})
		if ev.SessionID != "" {
			out.Evidence = append(out.Evidence, model.Evidence{Kind: "audit_session", Value: ev.SessionID})
		}
	}
	attachContext(out, hostID, &p)
	out.Source = "auditd"
	return []model.BehaviorEvent{*out}
}

func readProcBrief(root *fsutil.Root, pid int) (Proc, bool) {
	base := "/proc/" + strconv.Itoa(pid)
	comm, err := root.ReadString(base + "/comm")
	if err != nil {
		return Proc{}, false
	}
	p := Proc{PID: pid, Comm: strings.TrimSpace(comm)}
	if s, err := root.ReadString(base + "/stat"); err == nil {
		if c, ppid, _, _, start, ok := parseStatFields(s); ok {
			p.Comm, p.PPID, p.StartTime = c, ppid, start
		}
	}
	if b, err := root.ReadFile(base + "/cmdline"); err == nil {
		p.Cmdline = truncate(strings.TrimSpace(strings.ReplaceAll(strings.TrimRight(string(b), "\x00"), "\x00", " ")), maxCmdlineLen)
	}
	if target, err := os.Readlink(root.Path(base + "/exe")); err == nil {
		p.Exe = target
	}
	return p, true
}
