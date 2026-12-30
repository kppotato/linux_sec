package server

import (
	"crypto/rand"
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
	"time"
)

const (
	auditGenesisHash   = "genesis"
	auditPhaseIntent   = "intent"
	auditPhaseDone     = "complete"
	auditPhaseRecov    = "recovered" // 旧版本终态标记；不再用于清除 pending intent。
	auditPhaseResolved = "resolved"
)

var ErrAuditReconcileUnresolved = errors.New("审计 intent 恢复结果无法确认")

// AuditEvent 独立安全审计记录。该日志 append-only，不依赖 IntrusionNode 等
// 可被普通 API 修改的数据，并通过递增序号与哈希链检测历史篡改。
type AuditEvent struct {
	ID         string    `json:"id"`
	Seq        uint64    `json:"seq"`
	PrevHash   string    `json:"prev_hash"`
	Hash       string    `json:"hash"`
	OpID       string    `json:"op_id,omitempty"`
	Phase      string    `json:"phase,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
	Actor      string    `json:"actor"`
	Role       Role      `json:"role"`
	Action     string    `json:"action"`
	Target     string    `json:"target,omitempty"`
	IncidentID string    `json:"incident_id,omitempty"`
	Before     string    `json:"before,omitempty"`
	After      string    `json:"after,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Result     string    `json:"result"`
	Source     string    `json:"source"`
	RemoteAddr string    `json:"remote_addr,omitempty"`
	Detail     string    `json:"detail,omitempty"`
}

// auditEventHash 覆盖前一条事件 Hash 与当前事件全部业务字段。
func auditEventHash(prevHash string, ev AuditEvent) string {
	ev.Hash = ""
	canonical, _ := json.Marshal(ev)
	sum := sha256.Sum256([]byte(prevHash + "\n" + string(canonical)))
	return hex.EncodeToString(sum[:])
}

// auditChainState 记录审计链尾状态，用于检测尾部截断或整个日志文件被替换。
type auditChainState struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

func auditStatePath(path string) string { return path + ".state" }

func loadAuditState(path string) (auditChainState, bool, error) {
	data, err := readPrivateFileOptional(path)
	if err != nil {
		return auditChainState{}, false, err
	}
	if len(data) == 0 {
		return auditChainState{}, false, nil
	}
	var st auditChainState
	if err := json.Unmarshal(data, &st); err != nil {
		return auditChainState{}, true, fmt.Errorf("解析审计链尾状态失败: %w", err)
	}
	return st, true, nil
}

func saveAuditState(path string, st auditChainState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return atomicWritePrivate(path, data)
}

// RemoteAuditSink 远端独立追加式审计存储扩展点（本轮未内置远端实现，避免无声丢弃本地记录）。
type RemoteAuditSink interface {
	Append(ev AuditEvent) error
}

// AuditLog 安全审计日志（0600、append-only、哈希链、逐条 fsync）。
type AuditLog struct {
	mu       sync.Mutex
	path     string
	lastSeq  uint64
	lastHash string
	broken   error
	hooks    persistHooks    // 测试注入 Append 故障
	remote   RemoteAuditSink // 可选远端镜像；失败仅告警，本地记录永不丢弃
}

// SetRemoteSink 配置远端追加式审计镜像（需由外部实现）。
func (l *AuditLog) SetRemoteSink(sink RemoteAuditSink) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.remote = sink
	l.mu.Unlock()
}

func NewAuditLog(path string) (*AuditLog, error) {
	return NewAuditLogWithHooks(path, defaultPersistHooks())
}

// NewAuditLogWithHooks 初始化审计日志并校验既有哈希链。
// 损坏的审计文件绝不被当成空日志：始终返回明确错误，由调用方拒绝启动。
func NewAuditLogWithHooks(path string, hooks persistHooks) (*AuditLog, error) {
	if err := ensurePrivateDirectory(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("创建或校验审计目录失败: %w", err)
	}
	l := &AuditLog{path: path, lastHash: auditGenesisHash, hooks: hooks}
	info, err := os.Lstat(path)
	if err == nil {
		if err := verifyPrivateOwner(path, info); err != nil {
			return nil, err
		}
		if _, err := readPrivateFile(path); err != nil {
			return nil, err
		}
		seq, hash, err := l.verifyChainLocked()
		if err != nil {
			l.broken = err
			return nil, fmt.Errorf("审计链校验失败（拒绝将损坏日志视为空日志）: %w", err)
		}
		st, exists, err := loadAuditState(auditStatePath(path))
		if err != nil {
			return nil, err
		}
		if exists && (st.Seq != seq || st.Hash != hash) {
			return nil, fmt.Errorf("审计链尾状态与日志不一致（疑似截断或替换）：state.seq=%d log.seq=%d", st.Seq, seq)
		}
		if !exists && seq > 0 {
			if err := saveAuditState(auditStatePath(path), auditChainState{Seq: seq, Hash: hash}); err != nil {
				return nil, fmt.Errorf("初始化审计链尾状态失败: %w", err)
			}
		}
		l.lastSeq, l.lastHash = seq, hash
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("检查审计日志失败: %w", err)
	}
	return l, nil
}

// verifyChainLocked 逐行校验序号连续性、PrevHash 链接与当前事件 Hash。
func (l *AuditLog) verifyChainLocked() (uint64, string, error) {
	data, err := os.ReadFile(l.path)
	if err != nil {
		return 0, "", fmt.Errorf("读取审计日志失败: %w", err)
	}
	lines := strings.Split(string(data), "\n")
	var seq uint64
	prev := auditGenesisHash
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return 0, "", fmt.Errorf("第 %d 行无法解析: %w", i+1, err)
		}
		if ev.Seq != seq+1 {
			return 0, "", fmt.Errorf("第 %d 行序号不连续（期望 %d，实际 %d）", i+1, seq+1, ev.Seq)
		}
		if ev.PrevHash != prev {
			return 0, "", fmt.Errorf("第 %d 行前序哈希断链", i+1)
		}
		if want := auditEventHash(prev, ev); ev.Hash != want {
			return 0, "", fmt.Errorf("第 %d 行内容哈希不匹配（疑似篡改）", i+1)
		}
		seq, prev = ev.Seq, ev.Hash
	}
	return seq, prev, nil
}

// Append 追加一条审计事件并落盘；失败不推进链状态，绝不静默丢弃。
func (l *AuditLog) Append(ev AuditEvent) (string, error) {
	final, remote, err := l.appendLocal(ev)
	if err != nil {
		return "", err
	}
	if remote != nil {
		if err := remote.Append(final); err != nil {
			warnSecurity("远端审计镜像写入失败（本地记录已保留）: %v", err)
		}
	}
	return final.ID, nil
}

func (l *AuditLog) appendLocal(ev AuditEvent) (AuditEvent, RemoteAuditSink, error) {
	if l == nil {
		return AuditEvent{}, nil, errors.New("审计日志未初始化")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken != nil {
		return AuditEvent{}, nil, fmt.Errorf("审计链已损坏，拒绝写入: %w", l.broken)
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.ID == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return AuditEvent{}, nil, fmt.Errorf("生成审计事件 ID 失败: %w", err)
		}
		ev.ID = hex.EncodeToString(b[:])
	}
	ev.Seq = l.lastSeq + 1
	ev.PrevHash = l.lastHash
	ev.Hash = auditEventHash(l.lastHash, ev)
	line, err := json.Marshal(ev)
	if err != nil {
		return AuditEvent{}, nil, err
	}
	line = append(line, '\n')
	h := l.hooks
	if h.Append != nil {
		if err := h.Append(l.path, line); err != nil {
			return AuditEvent{}, nil, fmt.Errorf("追加审计日志失败: %w", err)
		}
	} else {
		if err := appendAuditLine(l.path, line); err != nil {
			// 目录 fsync 失败时行可能已落盘：禁止本进程继续写入，防止序号重复导致断链；
			// 重启时由 verifyChainLocked 校验实际链尾并继续。
			if errors.Is(err, errDirSync) {
				l.broken = err
			}
			return AuditEvent{}, nil, fmt.Errorf("追加审计日志失败: %w", err)
		}
	}
	if err := saveAuditState(auditStatePath(l.path), auditChainState{Seq: ev.Seq, Hash: ev.Hash}); err != nil {
		warnSecurity("审计链尾状态写入失败，禁止继续追加: %v", err)
		l.broken = err
		return AuditEvent{}, nil, fmt.Errorf("写入审计链尾状态失败: %w", err)
	}
	l.lastSeq, l.lastHash = ev.Seq, ev.Hash
	return ev, l.remote, nil
}

func appendAuditLine(path string, line []byte) error {
	if err := verifyPrivateDirectoryPath(filepath.Dir(path), false); err != nil {
		return fmt.Errorf("审计日志目录不安全: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	origSize, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		_ = f.Close()
		return err
	}
	rollback := func() {
		_ = f.Truncate(origSize)
		_ = f.Sync()
		_ = f.Close()
	}
	if _, err := f.Write(line); err != nil {
		rollback()
		return err
	}
	if err := f.Sync(); err != nil {
		rollback()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("%w: %v", errDirSync, err)
	}
	if err := dirSyncDefault(d); err != nil {
		_ = d.Close()
		return fmt.Errorf("%w: %v", errDirSync, err)
	}
	return d.Close()
}

// Begin 写入关键操作的 intent 记录，返回操作 ID；如果审计不可写，业务操作禁止执行。
func (l *AuditLog) Begin(ev AuditEvent) (string, error) {
	if l == nil {
		return "", errors.New("审计日志未初始化")
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("生成操作 ID 失败: %w", err)
	}
	opID := hex.EncodeToString(b[:])
	ev.OpID = opID
	ev.Phase = auditPhaseIntent
	ev.Result = "intent"
	if _, err := l.Append(ev); err != nil {
		return "", err
	}
	return opID, nil
}

// Complete 写入关键操作的完成记录（含最终状态与结果，不含任何 Token/密码/私钥明文）。
func (l *AuditLog) Complete(opID, after, result, detail string) error {
	if l == nil {
		return errors.New("审计日志未初始化")
	}
	evs, err := l.allEventsWithError()
	if err != nil {
		return err
	}
	var intent *AuditEvent
	for i := range evs {
		if evs[i].OpID == opID && evs[i].Phase == auditPhaseIntent {
			cp := evs[i]
			intent = &cp
			break
		}
	}
	if intent == nil {
		return fmt.Errorf("未找到操作 %s 的审计 intent", opID)
	}
	intent.Phase = auditPhaseDone
	intent.After = after
	intent.Result = result
	intent.Detail = detail
	intent.Timestamp = time.Now().UTC()
	intent.ID = ""
	_, err = l.Append(*intent)
	return err
}

// PendingIntents 返回尚未完成的关键操作 intent（用于启动恢复核对）。
func (l *AuditLog) PendingIntents() ([]AuditEvent, error) {
	evs, err := l.allEventsWithError()
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	for _, ev := range evs {
		terminal := ev.Phase == auditPhaseDone
		if ev.Phase == auditPhaseResolved && (ev.Result == "committed" || ev.Result == "not_applied") {
			terminal = true
		}
		// 旧版本 recovered 可能将 mismatch/unknown 当成已恢复，故一律不视为终态。
		if ev.OpID != "" && terminal {
			done[ev.OpID] = true
		}
	}
	var pending []AuditEvent
	for _, ev := range evs {
		if ev.OpID != "" && ev.Phase == auditPhaseIntent && !done[ev.OpID] {
			pending = append(pending, ev)
		}
	}
	return pending, nil
}

// Reconcile 只对可证明的最终状态结清 intent：consistent 表示操作已提交，
// not_applied 表示持久化状态可证明操作未执行。mismatch/unknown 保持 pending 并返回错误。
func (l *AuditLog) Reconcile(check func(AuditEvent) (after, status string, err error)) (int, error) {
	if check == nil {
		return 0, fmt.Errorf("%w: 未提供业务状态检查器", ErrAuditReconcileUnresolved)
	}
	pending, err := l.PendingIntents()
	if err != nil {
		return 0, err
	}
	resolved := 0
	for _, intent := range pending {
		after, status, checkErr := check(intent)
		if checkErr != nil {
			status = "unknown"
		}
		result := ""
		switch status {
		case "consistent":
			result = "committed"
		case "not_applied":
			result = "not_applied"
		default:
			if checkErr != nil {
				return resolved, fmt.Errorf("%w: op_id=%s action=%s status=%s: %v", ErrAuditReconcileUnresolved, intent.OpID, intent.Action, status, checkErr)
			}
			return resolved, fmt.Errorf("%w: op_id=%s action=%s status=%s", ErrAuditReconcileUnresolved, intent.OpID, intent.Action, status)
		}
		ev := intent
		ev.Phase = auditPhaseResolved
		ev.After = after
		ev.Result = result
		ev.Detail = "启动恢复核对已确认操作结果"
		ev.ID = ""
		if _, err := l.Append(ev); err != nil {
			return resolved, err
		}
		resolved++
	}
	return resolved, nil
}

// allEventsWithError 读取全部审计记录，用于关键操作完成与启动恢复核对，不能受 API 分页上限影响。
func (l *AuditLog) allEventsWithError() ([]AuditEvent, error) {
	if l == nil {
		return nil, errors.New("审计日志未初始化")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken != nil {
		return nil, fmt.Errorf("审计链已损坏: %w", l.broken)
	}
	data, err := os.ReadFile(l.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("读取审计日志失败: %w", err)
	}
	lines := strings.Split(string(data), "\n")
	events := make([]AuditEvent, 0, len(lines))
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("审计日志第 %d 行无法解析", i+1)
		}
		events = append(events, ev)
	}
	return events, nil
}

// ListWithError 倒序读取最近 limit 条审计记录；审计链损坏或读取失败返回明确错误。
func (l *AuditLog) ListWithError(limit int, action, actor string) ([]AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	evs, err := l.allEventsWithError()
	if err != nil {
		return nil, err
	}
	out := make([]AuditEvent, 0, limit)
	action = strings.ToLower(strings.TrimSpace(action))
	actor = strings.TrimSpace(actor)
	for i := len(evs) - 1; i >= 0 && len(out) < limit; i-- {
		ev := evs[i]
		if action != "" && ev.Action != action {
			continue
		}
		if actor != "" && ev.Actor != actor {
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

// List 兼容包装：链损坏时返回空（调用关键接口请使用 ListWithError）。
func (l *AuditLog) List(limit int, action, actor string) []AuditEvent {
	evs, _ := l.ListWithError(limit, action, actor)
	return evs
}
