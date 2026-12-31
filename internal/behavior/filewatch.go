package behavior

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 文件事件规则：基于独立采集的 FileEvent（auditd/eBPF）判断敏感路径写入、Web 目录落地、持久化修改。

// sensitivePathCategories 高价值路径 → 类别。
var sensitivePathCategories = []struct {
	prefix string
	cat    string
}{
	{"/etc/passwd", "credential"},
	{"/etc/shadow", "credential"},
	{"/etc/group", "credential"},
	{"/etc/gshadow", "credential"},
	{"/etc/sudoers", "credential"},
	{"/etc/sudoers.d", "credential"},
	{"/etc/ssh/sshd_config", "ssh"},
	{"/etc/ssh/authorized_keys", "ssh"},
	{"/root/.ssh", "ssh"},
	{"/etc/cron.d", "persistence"},
	{"/etc/crontab", "persistence"},
	{"/var/spool/cron", "persistence"},
	{"/etc/systemd/system", "persistence"},
	{"/lib/systemd/system", "persistence"},
	{"/etc/rc.local", "persistence"},
	{"/etc/ld.so.preload", "persistence"},
	{"/etc/ld.so.conf.d", "persistence"},
	{"/etc/profile.d", "persistence"},
	{"/etc/profile", "persistence"},
	{"/root/.bashrc", "persistence"},
	{"/var/www", "webroot"},
	{"/usr/share/nginx/html", "webroot"},
	{"/usr/local/nginx/html", "webroot"},
	{"/var/lib/tomcat", "webroot"},
	{"/usr/local/tomcat/webapps", "webroot"},
	{"/var/lib/mysql", "dbdata"},
	{"/etc/mysql", "dbdata"},
	{"/var/lib/redis", "dbdata"},
	{"/etc/redis", "dbdata"},
	{"/var/lib/postgresql", "dbdata"},
	{"/etc/postgresql", "dbdata"},
	{"/var/lib/mongodb", "dbdata"},
	{"/tmp", "tmp"},
	{"/var/tmp", "tmp"},
	{"/dev/shm", "tmp"},
}

// classifyPath 返回路径所属敏感类别（"" 表示不在关注范围）。
func classifyPath(p string) string {
	if p == "" {
		return ""
	}
	p = path.Clean(p)
	for _, s := range sensitivePathCategories {
		if p == s.prefix || strings.HasPrefix(p, s.prefix+"/") {
			return s.cat
		}
	}
	// /home/*/.ssh 与 /root/.ssh/authorized_keys
	if strings.HasSuffix(p, "/.ssh/authorized_keys") || strings.HasSuffix(p, "/.ssh/authorized_keys2") {
		return "ssh"
	}
	if strings.Contains(p, "/webapps/") {
		return "webroot"
	}
	return ""
}

// webScriptExts Web 目录下的可执行脚本扩展名。
var webScriptExts = map[string]bool{
	".php": true, ".php3": true, ".php4": true, ".php5": true, ".phtml": true,
	".jsp": true, ".jspx": true, ".war": true, ".asp": true, ".aspx": true,
	".ashx": true, ".cgi": true,
}

func isWebScript(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	if webScriptExts[ext] {
		return true
	}
	// 双扩展名 shell.php.jpg 之类
	lower := strings.ToLower(p)
	for e := range webScriptExts {
		if strings.Contains(lower, e+".") || strings.HasSuffix(lower, e) {
			return true
		}
	}
	return false
}

// trustedWriters 合法的系统写入者（包管理/账户管理/配置管理），不参与文件告警。
var trustedWriters = map[string]bool{
	"dpkg": true, "rpm": true, "apt": true, "apt-get": true, "aptitude": true,
	"yum": true, "dnf": true, "apk": true, "pacman": true, "zypper": true,
	"ansible": true, "ansible-playbook": true, "puppet": true, "chef-client": true,
	"salt-minion": true, "salt-call": true, "cloud-init": true, "cloud-init-local": true,
	"systemd": true, "systemctl": true, "update-ca-certificates": true, "postinst": true,
	"useradd": true, "usermod": true, "userdel": true, "passwd": true, "chpasswd": true,
	"chage": true, "gpasswd": true, "visudo": true, "groupadd": true, "groupmod": true,
	"logrotate": true, "cron": true, "crond": true, "anacron": true,
}

// isMutatingFileOp 判断文件操作是否会改变文件内容/权限。
func isMutatingFileOp(op string) bool {
	switch op {
	case "create", "write", "open_write", "unlink", "rename", "chmod", "truncate":
		return true
	}
	return false
}

// EvaluateFileEvent 对一条文件事件套用规则，返回行为事件（0 或 1 条）。
func EvaluateFileEvent(ev model.FileEvent, hostID string) []model.BehaviorEvent {
	if !ev.Success || ev.Path == "" || !isMutatingFileOp(ev.Operation) {
		return nil
	}
	comm := normalizeComm(ev.Comm)
	cat := classifyPath(ev.Path)
	if cat == "" && ev.OldPath != "" {
		cat = classifyPath(ev.OldPath)
	}
	if cat == "" {
		return nil
	}
	// 包管理/账户管理/配置管理/发布工具的合法写入不告警。
	if trustedWriters[comm] {
		return nil
	}

	// 登录身份（audit auid）与进程 uid 不一致地写账户/权限文件，是提权后修改账户的典型链路。
	// auid 缺失或不可信时绝不猜测提权，沿用原有规则并显式标记证据缺失。
	loginUID := sanitizeAuditUID(ev.LoginUID)
	identityMismatch := loginUID != "" && loginUID != strconv.Itoa(ev.UID)

	rule, sev, title := "", model.High, ""
	switch {
	case (cat == "credential" || cat == "ssh") && identityMismatch:
		rule, sev, title = "BEH-033", model.Critical, "账户/权限文件异常写入（登录身份与进程身份不一致）"
	case cat == "webroot" && isWebScript(ev.Path):
		rule, sev, title = "BEH-027", model.Critical, "Web 目录异常写入可执行脚本"
	case cat == "credential" || cat == "ssh" || cat == "persistence":
		switch {
		case IsServiceProc(comm):
			rule, sev, title = "BEH-021", model.High, "服务进程写/改敏感文件"
		case cat == "persistence":
			rule, sev, title = "BEH-028", model.High, "持久化文件异常修改"
		default:
			rule, sev, title = "BEH-030", model.High, "敏感路径被异常进程写入"
		}
	case cat == "dbdata":
		if isDBServer(comm) {
			return nil // 数据库自身写数据目录属正常
		}
		rule, sev, title = "BEH-031", model.Medium, "服务角色业务目录异常写入"
	case cat == "tmp":
		return nil // 临时目录由行为规则与静态检查覆盖
	default:
		return nil
	}

	now := ev.Time
	opText := ev.Operation
	target := fmt.Sprintf("%s (%s)", ev.Path, opText)
	if ev.OldPath != "" {
		target = fmt.Sprintf("%s → %s (%s)", ev.OldPath, ev.Path, opText)
	}
	loginText := ""
	if loginUID != "" {
		loginText = fmt.Sprintf(", login_uid=%s", loginUID)
		if ev.SessionID != "" {
			loginText += fmt.Sprintf(", ses=%s", ev.SessionID)
		}
		if identityMismatch {
			loginText += "（登录身份与进程 uid 不一致，存在提权链路）"
		}
	}
	advice := "核对该写入是否为合法变更；非预期时立即保留文件副本/日志，排查来源进程与登录记录"
	if rule == "BEH-033" {
		advice = "按 login_uid 与 ses 回溯登录会话和提权命令，核对是否为授权账户变更；非授权时隔离节点并保留 audit 日志"
	}
	e := model.BehaviorEvent{
		Time:         now,
		Rule:         rule,
		Severity:     sev,
		Title:        title,
		Target:       target,
		Detail:       fmt.Sprintf("进程 %s(pid=%d, uid=%d%s) 对 %s 执行 %s（成功）", comm, ev.Proc.PID, ev.UID, loginText, ev.Path, opText),
		Advice:       advice,
		MITRE:        RuleMetaOf(rule).MITRE,
		Container:    ev.Container,
		Proc:         &ev.Proc,
		Comm:         comm,
		Files:        []model.FileEvent{ev},
		Source:       ev.Source,
		TimeSource:   ev.TimeSource,
		Completeness: ev.Completeness,
	}
	if ev.EventID != "" {
		e.EventID = ev.EventID
	}
	if ev.OldPath != "" {
		e.Evidence = append(e.Evidence, model.Evidence{Kind: "file", Value: "rename " + ev.OldPath + " -> " + ev.Path})
	} else {
		e.Evidence = append(e.Evidence, model.Evidence{Kind: "file", Value: opText + " " + ev.Path})
	}
	if ev.Exe != "" {
		e.Evidence = append(e.Evidence, model.Evidence{Kind: "exe", Value: ev.Exe})
	}
	if loginUID != "" {
		e.Evidence = append(e.Evidence, model.Evidence{Kind: "login_uid", Value: loginUID})
		if ev.SessionID != "" {
			e.Evidence = append(e.Evidence, model.Evidence{Kind: "audit_session", Value: ev.SessionID})
		}
	}
	attachContext(&e, hostID, nil)
	return []model.BehaviorEvent{e}
}

// sanitizeAuditUID 过滤 audit auid 未设置哨兵值；仅返回可归因的真实登录 UID。
func sanitizeAuditUID(s string) string {
	s = strings.TrimSpace(s)
	switch s {
	case "", "4294967295", "-1", "unset", "?":
		return ""
	}
	return s
}
