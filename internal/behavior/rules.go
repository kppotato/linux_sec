package behavior

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// RuleMeta 规则元数据（固定 ID、分类、基础分、ATT&CK）。
type RuleMeta struct {
	ID        string
	Title     string
	Kind      string // entry / behavior / self / file / net / health
	MITRE     string
	BaseScore int
}

// ruleMetas 规则表（v1.1：BEH-001~035）。规则 ID 固定，不随顺序变化。
var ruleMetas = map[string]RuleMeta{
	"BEH-001": {ID: "BEH-001", Title: "服务进程派生 Shell", Kind: "entry", MITRE: "T1059.004", BaseScore: 30},
	"BEH-002": {ID: "BEH-002", Title: "服务进程派生下载/网络工具", Kind: "entry", MITRE: "T1105", BaseScore: 30},
	"BEH-003": {ID: "BEH-003", Title: "服务进程派生解释器内联代码", Kind: "entry", MITRE: "T1059", BaseScore: 30},
	"BEH-004": {ID: "BEH-004", Title: "新进程从可写/临时目录执行", Kind: "behavior", MITRE: "T1036", BaseScore: 15},
	"BEH-005": {ID: "BEH-005", Title: "新进程可执行文件已被删除", Kind: "behavior", MITRE: "T1070.004", BaseScore: 20},
	"BEH-006": {ID: "BEH-006", Title: "新进程命令行命中可疑特征", Kind: "behavior", MITRE: "T1059", BaseScore: 25},
	"BEH-007": {ID: "BEH-007", Title: "服务进程派生敏感凭据读取", Kind: "entry", MITRE: "T1003", BaseScore: 30},
	"BEH-008": {ID: "BEH-008", Title: "服务进程派生提权操作", Kind: "entry", MITRE: "T1548", BaseScore: 40},
	"BEH-009": {ID: "BEH-009", Title: "服务进程派生持久化写入", Kind: "entry", MITRE: "T1053", BaseScore: 30},
	"BEH-010": {ID: "BEH-010", Title: "服务进程派生横向工具", Kind: "entry", MITRE: "T1021", BaseScore: 25},
	"BEH-011": {ID: "BEH-011", Title: "服务进程派生 webshell 落地/执行", Kind: "entry", MITRE: "T1505.003", BaseScore: 40},
	"BEH-012": {ID: "BEH-012", Title: "容器内服务进程异常派生", Kind: "entry", MITRE: "T1059", BaseScore: 30},
	"BEH-013": {ID: "BEH-013", Title: "挖矿特征", Kind: "behavior", MITRE: "T1496", BaseScore: 35},
	"BEH-014": {ID: "BEH-014", Title: "反弹 Shell 外联", Kind: "net", MITRE: "T1071", BaseScore: 35},
	"BEH-015": {ID: "BEH-015", Title: "无文件/内存马特征", Kind: "self", MITRE: "T1027", BaseScore: 25},
	"BEH-016": {ID: "BEH-016", Title: "非预期提权", Kind: "behavior", MITRE: "T1068", BaseScore: 20},
	"BEH-017": {ID: "BEH-017", Title: "关键系统文件被写入", Kind: "file", MITRE: "T1098", BaseScore: 30},
	"BEH-018": {ID: "BEH-018", Title: "容器逃逸行为", Kind: "entry", MITRE: "T1611", BaseScore: 40},
	"BEH-019": {ID: "BEH-019", Title: "隧道/代理工具", Kind: "entry", MITRE: "T1572", BaseScore: 25},
	"BEH-020": {ID: "BEH-020", Title: "容器异常网络", Kind: "net", MITRE: "T1571", BaseScore: 20},
	"BEH-021": {ID: "BEH-021", Title: "服务进程写/改敏感文件", Kind: "file", MITRE: "T1098", BaseScore: 30},
	"BEH-022": {ID: "BEH-022", Title: "服务进程异常外联", Kind: "net", MITRE: "T1071", BaseScore: 25},
	"BEH-023": {ID: "BEH-023", Title: "服务进程加载异常动态库/模块", Kind: "self", MITRE: "T1574", BaseScore: 25},
	"BEH-024": {ID: "BEH-024", Title: "服务进程可执行匿名内存映射", Kind: "self", MITRE: "T1027", BaseScore: 30},
	"BEH-025": {ID: "BEH-025", Title: "服务进程身份异常变化", Kind: "self", MITRE: "T1068", BaseScore: 20},
	"BEH-026": {ID: "BEH-026", Title: "数据库模块/UDF 加载", Kind: "self", MITRE: "T1505", BaseScore: 35},
	"BEH-027": {ID: "BEH-027", Title: "Web 目录异常写入", Kind: "file", MITRE: "T1505.003", BaseScore: 35},
	"BEH-028": {ID: "BEH-028", Title: "持久化文件异常修改", Kind: "file", MITRE: "T1053", BaseScore: 30},
	"BEH-029": {ID: "BEH-029", Title: "采集源异常", Kind: "health", MITRE: "", BaseScore: 15},
	"BEH-030": {ID: "BEH-030", Title: "敏感路径被异常进程写入", Kind: "file", MITRE: "T1098", BaseScore: 25},
	"BEH-031": {ID: "BEH-031", Title: "服务角色业务目录异常写入", Kind: "file", MITRE: "T1105", BaseScore: 20},
	"BEH-032": {ID: "BEH-032", Title: "敏感文件完整性基线偏离", Kind: "file", MITRE: "T1565.001", BaseScore: 35},
	"BEH-033": {ID: "BEH-033", Title: "账户/权限文件异常写入（登录身份链路）", Kind: "file", MITRE: "T1098", BaseScore: 35},
	"BEH-034": {ID: "BEH-034", Title: "主机时钟异常/事件时间不可信", Kind: "health", MITRE: "T1070.006", BaseScore: 25},
	"BEH-035": {ID: "BEH-035", Title: "Agent 自身完整性/运行状态异常", Kind: "health", MITRE: "T1562.001", BaseScore: 35},
}

// RuleMetaOf 返回规则元数据。
func RuleMetaOf(rule string) RuleMeta {
	if m, ok := ruleMetas[rule]; ok {
		return m
	}
	return RuleMeta{ID: rule, Title: rule, Kind: "behavior", BaseScore: 20}
}

// SeverityFromScore 将综合分映射为等级。
func SeverityFromScore(score int) model.Severity {
	switch {
	case score >= 80:
		return model.Critical
	case score >= 60:
		return model.High
	case score >= 40:
		return model.Medium
	case score > 0:
		return model.Low
	default:
		return model.Info
	}
}

// ScoreOf 返回规则基础分；critical 级别额外 +5。
func ScoreOf(rule string, sev model.Severity) int {
	m := RuleMetaOf(rule)
	s := m.BaseScore
	if s <= 0 {
		s = 20
	}
	if sev == model.Critical {
		s += 5
	}
	if s > 100 {
		s = 100
	}
	return s
}

// EventID 生成一次具体行为事件的唯一 ID（同一事件多次发生 ID 不同）。
func EventID(rule, pattern string, procKey model.ProcessKey, t time.Time) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d|%d", rule, pattern, procKey.Key(), t.UnixNano(), procKey.PID)))
	return "ev-" + hex.EncodeToString(sum[:8])
}

// shortHash 生成短哈希（16 位 hex）。
func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// ---------------- 新增规则特征（命令行视角） ----------------

var escapePatterns = []string{
	"nsenter", "unshare", "mount ", "chroot ", "/proc/sysrq-trigger", "/dev/kmsg",
	"release_agent", "docker.sock", "containerd.sock", "cgroup.procs", "pivot_root",
}

// MatchEscape 判断命令行是否命中容器逃逸特征。
func MatchEscape(cmd string) (string, bool) {
	c := strings.ToLower(cmd)
	if c == "" {
		return "", false
	}
	// 单独 mount/nsenter 可能被正常运维使用，但出现在容器服务进程派生链里即高危。
	for _, p := range escapePatterns {
		if strings.Contains(c, p) {
			return strings.TrimSpace(p), true
		}
	}
	return "", false
}

var tunnelPatterns = []string{
	"chisel", "frpc", "frps", "ngrok", "iodine", "dnscat", "gost", "ew_for_linux",
	"ssh -d ", "ssh -r ", "ssh -l ", "socat tcp", "socat exec",
}

// MatchTunnel 判断命令行是否命中隧道/代理工具特征。
func MatchTunnel(cmd string) (string, bool) {
	c := " " + strings.ToLower(cmd) + " "
	for _, p := range tunnelPatterns {
		if strings.Contains(c, p) {
			return strings.TrimSpace(p), true
		}
	}
	return "", false
}
