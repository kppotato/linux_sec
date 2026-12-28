package behavior

import (
	"regexp"
	"strconv"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 脱敏规则：命令行、证据在本地入库/上报前统一调用 Redact，避免口令、Token、密钥明文外泄。
var (
	reParamSecret = regexp.MustCompile(`(?i)(--?[a-z0-9_-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|pass)(?:=|\s+))("[^"]*"|'[^']*'|[^\s'"]+)`)
	reEnvSecret   = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*=)([^\s'"]+)`)
	reAuthHeader  = regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic|token)\s+)(\S+)`)
	reMySQLPass   = regexp.MustCompile(`(?i)(\b(?:mysql|mysqldump|mysqladmin|mariadb|sshpass|redis-cli)\b[^\n]*?\s-p)([^\s'"]+)`)
	reLongBlob    = regexp.MustCompile(`[A-Za-z0-9+/=_-]{64,}`)
)

// Redact 对命令行/证据做敏感信息脱敏，返回脱敏后的字符串。
func Redact(s string) string {
	if s == "" {
		return s
	}
	s = reAuthHeader.ReplaceAllString(s, "${1}***")
	s = reParamSecret.ReplaceAllString(s, "${1}***")
	s = reEnvSecret.ReplaceAllString(s, "${1}***")
	s = reMySQLPass.ReplaceAllString(s, "${1}***")
	s = reLongBlob.ReplaceAllStringFunc(s, func(m string) string {
		return "***<" + strconv.Itoa(len(m)) + ">"
	})
	return s
}

// RedactChain 返回脱敏后的进程链副本（不修改入参）。
func RedactChain(chain []model.ProcNode) []model.ProcNode {
	if len(chain) == 0 {
		return chain
	}
	out := make([]model.ProcNode, len(chain))
	for i, n := range chain {
		n.Cmdline = Redact(n.Cmdline)
		out[i] = n
	}
	return out
}

// isSensitiveKey 判断命令行是否包含需要脱敏的关键字。
func isSensitiveKey(s string) bool {
	l := strings.ToLower(s)
	for _, kw := range []string{"password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "credential"} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}
