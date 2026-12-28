package checks

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

// PasswdEntry /etc/passwd 中的一行。
type PasswdEntry struct {
	Name   string
	Passwd string
	UID    int
	GID    int
	Gecos  string
	Home   string
	Shell  string
	LineNo int
}

// ShadowEntry /etc/shadow 中的一行。
type ShadowEntry struct {
	Name     string
	Hash     string
	LastChg  int // 距 1970-01-01 的天数，0/空 表示需修改
	Min      int
	Max      int
	Warn     int
	Inactive int
	Expire   int
	LineNo   int
}

// ParsePasswd 解析 /etc/passwd 内容。
func ParsePasswd(lines []string) []PasswdEntry {
	var out []PasswdEntry
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(parts[2])
		gid, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, PasswdEntry{
			Name:   parts[0],
			Passwd: parts[1],
			UID:    uid,
			GID:    gid,
			Gecos:  parts[4],
			Home:   parts[5],
			Shell:  parts[6],
			LineNo: i + 1,
		})
	}
	return out
}

// ParseShadow 解析 /etc/shadow 内容。
func ParseShadow(lines []string) []ShadowEntry {
	var out []ShadowEntry
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 2 {
			continue
		}
		e := ShadowEntry{Name: parts[0], Hash: parts[1], LineNo: i + 1}
		atoi := func(idx int) int {
			if idx < len(parts) {
				if n, err := strconv.Atoi(strings.TrimSpace(parts[idx])); err == nil {
					return n
				}
			}
			return -1
		}
		e.LastChg = atoi(2)
		e.Min = atoi(3)
		e.Max = atoi(4)
		e.Warn = atoi(5)
		e.Inactive = atoi(6)
		e.Expire = atoi(7)
		out = append(out, e)
	}
	return out
}

// LoadPasswd 读取并解析 root 下的 /etc/passwd。
func LoadPasswd(root *fsutil.Root) ([]PasswdEntry, error) {
	lines, err := root.ReadLines("/etc/passwd")
	if err != nil {
		return nil, err
	}
	return ParsePasswd(lines), nil
}

// LoadShadow 读取并解析 root 下的 /etc/shadow。
func LoadShadow(root *fsutil.Root) ([]ShadowEntry, error) {
	lines, err := root.ReadLines("/etc/shadow")
	if err != nil {
		return nil, err
	}
	return ParseShadow(lines), nil
}

// IsLoginShell 判断 shell 是否可交互登录。
func IsLoginShell(shell string) bool {
	s := strings.TrimSpace(shell)
	if s == "" {
		return true // 缺省为 /bin/sh
	}
	base := s
	if idx := strings.LastIndex(s, "/"); idx >= 0 {
		base = s[idx+1:]
	}
	switch base {
	case "nologin", "false", "sync", "shutdown", "halt", "reboot", "true", "git-shell", "sftp-server":
		return false
	}
	if strings.Contains(s, "nologin") || strings.Contains(s, "false") {
		return false
	}
	return true
}

// ShadowStatus 口令哈希状态。
type ShadowStatus int

const (
	HashOK ShadowStatus = iota
	HashLocked
	HashEmpty
	HashWeakDES
	HashWeakMD5
	HashWeakSHA1
)

// ClassifyHash 判断哈希类型与强度。
func ClassifyHash(h string) ShadowStatus {
	switch {
	case h == "":
		return HashEmpty
	case strings.HasPrefix(h, "!") || strings.HasPrefix(h, "*"):
		return HashLocked
	case strings.HasPrefix(h, "$1$"):
		return HashWeakMD5
	case strings.HasPrefix(h, "$5$"):
		return HashWeakSHA1
	case strings.HasPrefix(h, "$y$"), strings.HasPrefix(h, "$7$"):
		return HashOK
	case strings.HasPrefix(h, "$6$"), strings.HasPrefix(h, "$2a$"), strings.HasPrefix(h, "$2b$"), strings.HasPrefix(h, "$2y$"):
		return HashOK
	case strings.HasPrefix(h, "$"):
		return HashOK
	default:
		// 无 $ 前缀的传统 DES crypt，长度 13
		if len(h) == 13 {
			return HashWeakDES
		}
		return HashOK
	}
}

// DaysSince 计算自 Unix 纪元起的天数距今多少天。
func DaysSince(days int, now time.Time) int {
	if days <= 0 {
		return -1
	}
	t := time.Unix(int64(days)*86400, 0)
	return int(now.Sub(t).Hours() / 24)
}

// FormatDays 格式化天数。
func FormatDays(days int) string {
	if days < 0 {
		return "未设置"
	}
	return fmt.Sprintf("%d 天", days)
}
