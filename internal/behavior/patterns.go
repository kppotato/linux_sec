package behavior

import "regexp"

// cmdPattern 新进程命令行可疑特征；critical 表示可单独判定为严重（反弹 Shell / 下载执行 / 挖矿）。
type cmdPattern struct {
	name     string
	re       *regexp.Regexp
	critical bool
}

func mustCmd(name, expr string, critical bool) cmdPattern {
	return cmdPattern{name: name, re: regexp.MustCompile("(?i)" + expr), critical: critical}
}

var cmdPatterns = []cmdPattern{
	mustCmd("反弹 Shell(/dev/tcp)", `/dev/(tcp|udp)/[0-9a-z.\-]+/\d+`, true),
	mustCmd("反弹 Shell(bash -i)", `\b(bash|sh|zsh|dash)\s+-i\b`, true),
	mustCmd("反弹 Shell(nc -e)", `\b(nc|ncat|netcat)\b[^|;&]*\s-e\s`, true),
	mustCmd("反弹 Shell(socat exec)", `\bsocat\b[^|;&]*\bexec\b`, true),
	mustCmd("反弹 Shell(mkfifo)", `\bmkfifo\b[^|;&]*\|\s*(nc|ncat|bash|sh)\b`, true),
	mustCmd("Python 反弹 Shell", `python[0-9.]*\s+-c\s+['"][^'"]*socket[^'"]*(connect|SOCK_STREAM)`, true),
	mustCmd("下载后直接执行(curl/wget|sh)", `\b(curl|wget)\b[^|;&\n]*\|\s*(ba)?sh\b`, true),
	mustCmd("挖矿程序/矿池", `\b(xmrig|minerd|kdevtmpfsi|kinsing|stratum\+tcp|stratum\+ssl|--donate-level|cryptonight)\b`, true),
	mustCmd("Base64 解码执行", `base64\s+(-d|--decode|-D)\b`, false),
	mustCmd("写入临时目录并赋权", `chmod\s+(\+x|777|755)\s+(/tmp|/var/tmp|/dev/shm)/`, false),
	mustCmd("清空/禁用历史记录", `\b(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null)\b`, false),
	mustCmd("写入计划任务", `(\||>>?)\s*(/etc/cron|/var/spool/cron)|\|\s*crontab\s+-`, false),
	mustCmd("写入 SSH 公钥", `(>>?|tee)\s*[^\s]*authorized_keys`, false),
	mustCmd("动态库注入(LD_PRELOAD)", `\bLD_PRELOAD=`, false),
}

// MatchCmdline 返回命令行命中的可疑特征名称（去重、保持顺序）以及是否包含严重特征。
func MatchCmdline(cmd string) (hits []string, critical bool) {
	if cmd == "" {
		return nil, false
	}
	seen := map[string]bool{}
	for _, p := range cmdPatterns {
		if p.re.MatchString(cmd) {
			if !seen[p.name] {
				seen[p.name] = true
				hits = append(hits, p.name)
			}
			if p.critical {
				critical = true
			}
		}
	}
	return hits, critical
}
