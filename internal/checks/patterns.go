package checks

import "regexp"

// Pattern 一条可疑特征。
type Pattern struct {
	Name string
	Re   *regexp.Regexp
}

func mustCompile(name, expr string) Pattern {
	return Pattern{Name: name, Re: regexp.MustCompile("(?i)" + expr)}
}

// suspiciousPatterns 命令/配置内容中的可疑特征（反弹 shell、下载执行、挖矿、隐蔽持久化）。
var suspiciousPatterns = []Pattern{
	mustCompile("反弹 Shell(/dev/tcp)", `/dev/(tcp|udp)/[0-9a-z.\-]+/\d+`),
	mustCompile("反弹 Shell(bash -i)", `\bbash\s+-i\b|\bsh\s+-i\b`),
	mustCompile("反弹 Shell(nc -e)", `\b(nc|ncat|netcat)\b[^|;&]*\s-e\s`),
	mustCompile("反弹 Shell(socat)", `\bsocat\b[^|;&]*\bexec\b`),
	mustCompile("反弹 Shell(mkfifo)", `\bmkfifo\b[^|;&]*\|\s*(nc|ncat|bash|sh)\b`),
	mustCompile("反弹 Shell(python socket)", `python[0-9.]*\s+-c\s+['"][^'"]*socket[^'"]*connect`),
	mustCompile("反弹 Shell(perl socket)", `perl\s+-e\s+['"][^'"]*(socket|IO::Socket)`),
	mustCompile("反弹 Shell(php fsockopen)", `php\s+-r\s+['"][^'"]*fsockopen`),
	mustCompile("下载后直接执行(curl|wget|sh)", `\b(curl|wget)\b[^|;&\n]*\|\s*(ba)?sh\b`),
	mustCompile("下载后直接执行(管道到 sh)", `\|\s*(ba)?sh\s+(-s|-c)?\s*(#|$|;)`),
	mustCompile("Base64 解码执行", `base64\s+(-d|--decode|-D)\b`),
	mustCompile("十六进制解码执行", `\bxxd\s+-r\b`),
	mustCompile("动态求值执行", `\beval\s+["'$]`),
	mustCompile("挖矿程序/矿池", `\b(xmrig|minerd|kdevtmpfsi|kinsing|stratum\+tcp|stratum\+ssl|--donate-level|cryptonight)\b`),
	mustCompile("清空/禁用历史记录", `\b(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|rm\s+-f?\s+.*bash_history)\b`),
	mustCompile("动态库注入(LD_PRELOAD)", `\bLD_PRELOAD=`),
	mustCompile("文件不可变属性(chattr +i)", `\bchattr\s+\+i\b`),
	mustCompile("写入可写目录执行", `(^|[\s;&|])(/tmp|/var/tmp|/dev/shm)/[^\s;&|]*`),
}

// MatchSuspicious 返回内容命中的可疑特征名称（去重，保持顺序）。
func MatchSuspicious(s string) []string {
	var hits []string
	seen := map[string]bool{}
	for _, p := range suspiciousPatterns {
		if p.Re.MatchString(s) {
			if !seen[p.Name] {
				seen[p.Name] = true
				hits = append(hits, p.Name)
			}
		}
	}
	return hits
}

// 进程命令行中额外关注的特征（比通用特征更严格，避免误报）。
var processPatterns = []Pattern{
	mustCompile("反弹 Shell(/dev/tcp)", `/dev/(tcp|udp)/[0-9a-z.\-]+/\d+`),
	mustCompile("反弹 Shell(nc -e)", `\b(nc|ncat|netcat)\b[^|;&]*\s-e\s`),
	mustCompile("反弹 Shell(socat)", `\bsocat\b[^|;&]*\bexec\b`),
	mustCompile("反弹 Shell(bash -i)", `\b(bash|sh|zsh|dash)\s+-i\b`),
	mustCompile("挖矿程序/矿池", `\b(xmrig|minerd|kdevtmpfsi|kinsing|ddgs|sysupdate|networkservice|stratum\+tcp|stratum\+ssl|--donate-level|cryptonight)\b`),
	mustCompile("base64 解码执行", `base64\s+(-d|--decode)\b[^|]*\|\s*(ba)?sh`),
	mustCompile("下载后执行", `\b(curl|wget)\b[^|;&]*\|\s*(ba)?sh\b`),
	mustCompile("Python 反弹 Shell", `python[0-9.]*\s+-c\s+['"][^'"]*socket[^'"]*(connect|SOCK_STREAM)`),
	mustCompile("Perl 反弹 Shell", `perl\s+-e\s+['"][^'"]*(socket|IO::Socket)`),
	mustCompile("隐藏历史记录", `\b(history\s+-c|unset\s+HISTFILE)\b`),
}

// MatchProcess 返回进程命令行命中的特征。
func MatchProcess(cmd string) []string {
	var hits []string
	for _, p := range processPatterns {
		if p.Re.MatchString(cmd) {
			hits = append(hits, p.Name)
		}
	}
	return hits
}

// 常见挖矿/后门进程名（精确匹配，避免误伤正常进程）。
var knownMalwareNames = map[string]bool{
	"xmrig": true, "minerd": true, "cpuminer": true, "kdevtmpfsi": true, "kinsing": true,
	"ddgs": true, "sysupdate": true, "networkservice": true, "sysguard": true,
	"watchbog": true, "kworkerds": true, "crondts": true, "rootak": true,
	"teamredminer": true, "nbminer": true, "t-rex": true, "ethminer": true,
}

// 常见合法 SUID/SGID 程序（按 basename 白名单）。
var suidWhitelist = map[string]bool{
	"su": true, "passwd": true, "sudo": true, "sudoedit": true, "mount": true, "umount": true,
	"ping": true, "ping6": true, "chsh": true, "chfn": true, "gpasswd": true, "newgrp": true,
	"pkexec": true, "polkit-agent-helper-1": true, "fusermount": true, "fusermount3": true,
	"crontab": true, "wall": true, "write": true, "ssh-keysign": true, "ssh-agent": true,
	"at": true, "dbus-daemon-launch-helper": true, "unix_chkpwd": true, "sg": true,
	"chage": true, "expiry": true, "locate": true, "mlocate": true, "pam_timestamp_check": true,
	"mount.nfs": true, "mount.cifs": true, "ntfs-3g": true, "vmware-user-suid-wrapper": true,
	"Xorg": true, "Xorg.wrap": true, "chrome-sandbox": true, "snap-confine": true,
	"postdrop": true, "postqueue": true, "sendmail": true, "lpr": true, "lppasswd": true,
	"gst-plugin-scanner": true, "newuidmap": true, "newgidmap": true, "ksu": true, "sudo.ws": true,
	"mate-system-monitor": true, "mount.ecryptfs_private": true, "ecryptfs-mount-private": true,
	"staprun": true, "traceroute6": true, "traceroute": true, "clockdiff": true,
}
