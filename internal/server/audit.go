package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// AuditEvent 独立安全审计记录。该日志为 append-only，不依赖 IntrusionNode 等
// 可被普通 API 修改的数据，确保事件关闭与凭据管理操作可追溯且不可被普通用户抹除。
type AuditEvent struct {
	ID         string    `json:"id"`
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

// AuditLog 安全审计日志（0600、append-only、逐条 fsync）。
type AuditLog struct {
	mu   sync.Mutex
	path string
}

func NewAuditLog(path string) (*AuditLog, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("创建审计目录失败: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if err := verifyPrivatePerm(path, info); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("检查审计日志失败: %w", err)
	}
	return &AuditLog{path: path}, nil
}

// Append 追加一条安全审计事件并落盘。返回事件 ID。
func (l *AuditLog) Append(ev AuditEvent) (string, error) {
	if l == nil {
		return "", errors.New("审计日志未初始化")
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.ID == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", fmt.Errorf("生成审计事件 ID 失败: %w", err)
		}
		ev.ID = hex.EncodeToString(b[:])
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return "", err
	}
	line = append(line, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if d, err := os.Open(filepath.Dir(l.path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return ev.ID, nil
}

// List 倒序读取最近 limit 条审计记录（仅超级管理员可调用）。
func (l *AuditLog) List(limit int, action, actor string) []AuditEvent {
	if l == nil {
		return nil
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	data, err := os.ReadFile(l.path)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	out := make([]AuditEvent, 0, limit)
	action = strings.ToLower(strings.TrimSpace(action))
	actor = strings.TrimSpace(actor)
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if action != "" && ev.Action != action {
			continue
		}
		if actor != "" && ev.Actor != actor {
			continue
		}
		out = append(out, ev)
	}
	return out
}
