package behavior

import (
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// Auditd 日志解析：把 /var/log/audit/audit.log 中按 msg=audit(ts:seq) 聚合的
// SYSCALL / EXECVE / PATH / CWD / SOCKADDR 记录还原为统一的 ExecEvent / FileEvent / NetEvent。
// 纯 Go 标准库实现，不依赖 auditd 工具；无 auditd 时由上层自动降级。

// auditEntry 一条 audit 事件（同一 msg=audit(ts:seq) 的多条记录合并）。
type auditEntry struct {
	ts      time.Time
	seq     string
	order   int
	typ     string
	fields  map[string]string
	paths   []string
	saddr   string
	args    []string
	argc    int
	syscall string
	success bool
	pid     int
	ppid    int
	uid     int
	euid    int
	exit    int
	exe     string
	key     string
	cwd     string
}

// 常见 x86_64 syscall 号到名称的映射（audit 日志里 syscall= 是数字）。
var auditSyscallNames = map[string]string{
	"2": "open", "257": "openat", "437": "openat2",
	"59": "execve", "322": "execveat",
	"42": "connect", "43": "accept", "49": "bind",
	"87": "unlink", "263": "unlinkat",
	"82": "rename", "264": "renameat", "265": "renameat2",
	"90": "chmod", "91": "fchmod", "268": "fchmodat",
}

func auditSyscall(fields map[string]string) string {
	s := fields["syscall"]
	if s == "" {
		return ""
	}
	if n, ok := auditSyscallNames[s]; ok {
		return n
	}
	if _, err := strconv.Atoi(s); err == nil {
		return "" // 未知 syscall 号
	}
	return strings.ToLower(s)
}

// ParseAuditLog 解析一段 audit.log 内容，返回执行、文件、网络三类事件。
func ParseAuditLog(data []byte) (execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent) {
	entries := parseAuditEntries(string(data))
	for _, e := range entries {
		switch auditSyscall(e.fields) {
		case "execve", "execveat":
			if ev, ok := e.toExecEvent(); ok {
				execs = append(execs, ev)
			}
		case "open", "openat", "openat2":
			if ev, ok := e.toOpenEvent(); ok {
				files = append(files, ev)
			}
		case "unlink", "unlinkat":
			if ev, ok := e.toFileEvent("unlink"); ok {
				files = append(files, ev)
			}
		case "rename", "renameat", "renameat2":
			if ev, ok := e.toRenameEvent(); ok {
				files = append(files, ev)
			}
		case "chmod", "fchmod", "fchmodat":
			if ev, ok := e.toFileEvent("chmod"); ok {
				files = append(files, ev)
			}
		case "connect":
			if ev, ok := e.toConnectEvent(); ok {
				nets = append(nets, ev)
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
			e.paths = append(e.paths, decodeAuditValue(fields["name"]))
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
			// 不是合法 key（如 PROCTITLE 的 proctitle="..." 已含 = 在值里），跳过本段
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

func (e *auditEntry) procKey() model.ProcessKey {
	return model.ProcessKey{PID: e.pid}
}

func (e *auditEntry) comm() string {
	base := e.exe
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	return base
}

func (e *auditEntry) toExecEvent() (model.ExecEvent, bool) {
	if e.pid <= 0 {
		return model.ExecEvent{}, false
	}
	cmd := strings.Join(e.args, " ")
	if cmd == "" {
		cmd = e.exe
	}
	ev := model.ExecEvent{
		EventID:  EventID("audit-exec", "", e.procKey(), e.ts),
		Time:     e.ts,
		Proc:     e.procKey(),
		PPID:     e.ppid,
		UID:      e.uid,
		EUID:     e.euid,
		Comm:     e.comm(),
		Exe:      e.exe,
		Cmdline:  Redact(cmd),
		Cwd:      e.cwd,
		Source:   "auditd",
		ExitCode: -1,
	}
	if e.success {
		ev.ExitCode = e.exit
	}
	return ev, true
}

func (e *auditEntry) toOpenEvent() (model.FileEvent, bool) {
	if len(e.paths) == 0 {
		return model.FileEvent{}, false
	}
	sys := auditSyscall(e.fields)
	flags := int64(0)
	switch sys {
	case "open":
		// open(pathname, flags)：a1 = flags（十六进制）
		flags, _ = strconv.ParseInt(e.fields["a1"], 16, 64)
	case "openat":
		// openat(dirfd, pathname, flags, mode)：a2 = flags（十六进制）
		flags, _ = strconv.ParseInt(e.fields["a2"], 16, 64)
	}
	// O_WRONLY(1) | O_RDWR(2) | O_CREAT(64) | O_TRUNC(512)
	if sys != "openat2" && flags&(1|2|64|512) == 0 {
		return model.FileEvent{}, false // 只读打开不产生文件事件
	}
	op := "open_write"
	if flags&64 != 0 {
		op = "create"
	}
	return e.fileEvent(e.paths[0], "", op), true
}

func (e *auditEntry) toFileEvent(op string) (model.FileEvent, bool) {
	if len(e.paths) == 0 {
		return model.FileEvent{}, false
	}
	return e.fileEvent(e.paths[0], "", op), true
}

func (e *auditEntry) toRenameEvent() (model.FileEvent, bool) {
	if len(e.paths) == 0 {
		return model.FileEvent{}, false
	}
	oldPath := e.paths[0]
	newPath := ""
	if len(e.paths) > 1 {
		newPath = e.paths[1]
	}
	if newPath == "" {
		return model.FileEvent{}, false
	}
	return e.fileEvent(newPath, oldPath, "rename"), true
}

func (e *auditEntry) fileEvent(path, oldPath, op string) model.FileEvent {
	if path != "" && !strings.HasPrefix(path, "/") && e.cwd != "" {
		path = strings.TrimRight(e.cwd, "/") + "/" + path
	}
	if oldPath != "" && !strings.HasPrefix(oldPath, "/") && e.cwd != "" {
		oldPath = strings.TrimRight(e.cwd, "/") + "/" + oldPath
	}
	ev := model.FileEvent{
		Time:      e.ts,
		Proc:      e.procKey(),
		PPID:      e.ppid,
		UID:       e.uid,
		Exe:       e.exe,
		Comm:      e.comm(),
		Path:      path,
		Operation: op,
		Success:   e.success,
		OldPath:   oldPath,
		Source:    "auditd",
	}
	ev.EventID = EventID("audit-file", op, ev.Proc, e.ts)
	return ev
}

func (e *auditEntry) toConnectEvent() (model.NetEvent, bool) {
	if e.pid <= 0 || e.saddr == "" {
		return model.NetEvent{}, false
	}
	family, ip, port, ok := parseSockaddr(e.saddr)
	if !ok || family == 0 {
		return model.NetEvent{}, false
	}
	ev := model.NetEvent{
		Time:       e.ts,
		Proc:       e.procKey(),
		PPID:       e.ppid,
		Exe:        e.exe,
		Comm:       e.comm(),
		Proto:      "tcp",
		RemoteIP:   ip,
		RemotePort: port,
		Direction:  "outbound",
		State:      "syn_sent",
		Success:    e.success,
		Source:     "auditd",
	}
	if family == 10 {
		ev.Proto = "tcp6"
	}
	ev.EventID = EventID("audit-net", "connect", ev.Proc, e.ts)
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

// EvaluateExecEvent 对一条 auditd 执行事件套用行为规则（父子链规则 + 新进程规则）。
// 父进程信息优先从 root 的 /proc/<ppid> 读取；父进程已退出时仅凭命令行特征判断。
func EvaluateExecEvent(ev model.ExecEvent, root *fsutil.Root, hostID string) []model.BehaviorEvent {
	if ev.Proc.PID <= 0 || ev.Comm == "" {
		return nil
	}
	p := Proc{
		PID:       ev.Proc.PID,
		PPID:      ev.PPID,
		Comm:      ev.Comm,
		Cmdline:   ev.Cmdline,
		Exe:       ev.Exe,
		Cwd:       ev.Cwd,
		UID:       ev.UID,
		EUID:      ev.EUID,
		StartTime: ev.Proc.StartTime,
		Container: ev.Container,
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
	attachContext(out, hostID, &p)
	out.Source = "auditd"
	if out.EventID == "" {
		out.EventID = ev.EventID
	}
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

// AuditTailer 增量读取 audit.log，按轮返回新增内容解析出的事件。
type AuditTailer struct {
	Path   string
	offset int64
	seen   bool
}

// NewAuditTailer 创建 audit 日志增量读取器。
func NewAuditTailer(path string) *AuditTailer {
	return &AuditTailer{Path: path}
}

// Available 判断日志文件是否存在可读。
func (t *AuditTailer) Available() bool {
	if t == nil || t.Path == "" {
		return false
	}
	_, err := os.Stat(t.Path)
	return err == nil
}

// Poll 读取自上次以来新增的完整行并解析事件；首次调用从文件末尾开始（避免启动时回放历史）。
func (t *AuditTailer) Poll() (execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent, err error) {
	if t == nil || t.Path == "" {
		return nil, nil, nil, errors.New("audit tailer not configured")
	}
	f, err := os.Open(t.Path)
	if err != nil {
		return nil, nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, nil, err
	}
	size := st.Size()
	if !t.seen {
		t.seen = true
		// 首次从当前末尾开始，避免回放历史日志造成告警风暴。
		t.offset = size
		return nil, nil, nil, nil
	}
	if size < t.offset { // 日志轮转/截断
		t.offset = 0
	}
	if size == t.offset {
		return nil, nil, nil, nil
	}
	if _, err := f.Seek(t.offset, 0); err != nil {
		return nil, nil, nil, err
	}
	buf := make([]byte, size-t.offset)
	n, _ := f.Read(buf)
	buf = buf[:n]
	// 只消费到最后一个换行，未写完的行留到下次。
	lastNL := strings.LastIndexByte(string(buf), '\n')
	if lastNL < 0 {
		return nil, nil, nil, nil
	}
	consumed := buf[:lastNL+1]
	t.offset += int64(len(consumed))
	execs, files, nets = ParseAuditLog(consumed)
	return execs, files, nets, nil
}
