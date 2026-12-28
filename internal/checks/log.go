package checks

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func init() {
	Register(Check{
		Name:   "log",
		Prefix: "LOG",
		Title:  "登录日志分析（认证失败爆破、异常登录、wtmp 登录记录）",
		Run:    runLogCheck,
	})
}

var (
	reFailedPass  = regexp.MustCompile(`Failed password for (?:invalid user )?(\S+) from (\S+) port \d+`)
	reInvalidUser = regexp.MustCompile(`Invalid user (\S*) from (\S+)`)
	reAccepted    = regexp.MustCompile(`Accepted (password|publickey|keyboard-interactive/pam) for (\S+) from (\S+) port \d+`)
	rePamFail     = regexp.MustCompile(`authentication failure;.*rhost=(\S+)`)
	reBreakIn     = regexp.MustCompile(`BREAK-IN ATTEMPT|Possible break-in attempt`)
)

func runLogCheck(ctx *Context) {
	root := ctx.Root
	// 收集认证日志文件。
	files := []string{}
	seen := map[string]bool{}
	for _, p := range ctx.Cfg.AuthLogFiles {
		var matches []string
		if strings.Contains(p, "*") {
			matches = root.Glob(p)
		} else if root.Exists(p) {
			matches = []string{p}
		}
		for _, m := range matches {
			if !seen[m] {
				seen[m] = true
				files = append(files, m)
			}
		}
	}

	failByIP := map[string]int{}
	failUsers := map[string]int{}
	invalidByIP := map[string]int{}
	type acceptRec struct {
		user, ip, method, line string
	}
	var accepts []acceptRec
	breakIns := 0

	for _, f := range files {
		lines, err := root.ReadLines(f)
		if err != nil {
			continue
		}
		for _, line := range lines {
			if m := reFailedPass.FindStringSubmatch(line); m != nil {
				failByIP[m[2]]++
				failUsers[m[1]]++
			}
			if m := reInvalidUser.FindStringSubmatch(line); m != nil {
				invalidByIP[m[2]]++
			}
			if m := rePamFail.FindStringSubmatch(line); m != nil {
				failByIP[m[1]]++
			}
			if m := reAccepted.FindStringSubmatch(line); m != nil {
				accepts = append(accepts, acceptRec{user: m[2], ip: m[3], method: m[1], line: line})
			}
			if reBreakIn.MatchString(line) {
				breakIns++
			}
		}
	}

	passwdUsers := map[string]bool{}
	if entries, err := LoadPasswd(root); err == nil {
		for _, e := range entries {
			passwdUsers[e.Name] = true
		}
	}

	// 1. 按来源 IP 汇总失败次数。
	ips := make([]string, 0, len(failByIP))
	for ip := range failByIP {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool { return failByIP[ips[i]] > failByIP[ips[j]] })
	for _, ip := range ips {
		n := failByIP[ip]
		if ctx.WhitelistedIP(ip) {
			continue
		}
		if n >= 10 {
			ctx.AddMITRE("log", model.High, fmt.Sprintf("SSH 口令爆破尝试（来源 %s，失败 %d 次）", ip, n),
				"认证日志", fmt.Sprintf("来源 IP %s 认证失败 %d 次；涉及账号: %s", ip, n, topUsers(failUsers)),
				"在防火墙/安全组封禁该 IP；确认未使用弱口令，并考虑启用 fail2ban 或仅公钥登录", "T1110.001")
		} else if n >= 3 {
			ctx.AddMITRE("log", model.Medium, fmt.Sprintf("SSH 多次认证失败（来源 %s，%d 次）", ip, n),
				"认证日志", fmt.Sprintf("来源 IP %s 认证失败 %d 次", ip, n),
				"确认是否为正常用户误操作；异常来源加入封禁名单", "T1110.001")
		}
	}

	// 2. 爆破后成功登录。
	for _, a := range accepts {
		if failByIP[a.ip] >= 3 && !ctx.WhitelistedIP(a.ip) {
			ctx.AddMITRE("log", model.Critical, fmt.Sprintf("同一来源先爆破后登录成功（%s → %s）", a.ip, a.user),
				"认证日志", fmt.Sprintf("%s 通过 %s 登录成功，此前失败 %d 次", a.user, a.method, failByIP[a.ip]),
				"立即确认该登录是否本人操作；否则判定账号失陷，重置口令、清除陌生公钥并排查持久化", "T1078")
		}
	}

	// 3. 登录成功记录：未知账号 / root 口令登录。
	unknownSeen := map[string]bool{}
	rootPasswordLogin := map[string]bool{}
	for _, a := range accepts {
		if len(passwdUsers) > 0 && !passwdUsers[a.user] && !unknownSeen[a.user] {
			unknownSeen[a.user] = true
			ctx.AddMITRE("log", model.High, "存在系统中不存在的账号登录成功记录",
				"认证日志", fmt.Sprintf("账号 %s 从 %s 通过 %s 登录成功，但 /etc/passwd 中无此账号", a.user, a.ip, a.method),
				"账号可能已被删除以抹除痕迹；结合登录时间排查当时的操作与新增文件", "T1070")
		}
		if a.user == "root" && a.method == "password" && !rootPasswordLogin[a.ip] {
			rootPasswordLogin[a.ip] = true
			ctx.AddMITRE("log", model.Medium, "root 使用口令从远端登录成功",
				"认证日志", fmt.Sprintf("root 从 %s 通过口令登录成功", a.ip),
				"确认是否本人操作；建议禁用 root 口令登录，改用普通用户 + sudo", "T1078")
		}
	}

	if breakIns > 0 {
		ctx.AddMITRE("log", model.Medium, "日志中出现 BREAK-IN ATTEMPT 记录", "认证日志",
			fmt.Sprintf("共 %d 条相关记录", breakIns), "结合上下文定位来源 IP 与时间点", "T1110")
	}
	if len(invalidByIP) > 0 {
		total := 0
		for _, n := range invalidByIP {
			total += n
		}
		ctx.Add("log", model.Info, "存在无效用户登录尝试", "认证日志",
			fmt.Sprintf("共 %d 次无效用户尝试，涉及 %d 个来源 IP", total, len(invalidByIP)),
			"属正常扫描噪声时无需处置；若集中在同源 IP 建议封禁")
	}

	// 4. wtmp 登录记录。
	checkWtmp(ctx)

	if len(files) == 0 {
		ctx.Note("log", "未找到认证日志文件（检查路径: "+strings.Join(ctx.Cfg.AuthLogFiles, ", ")+"）")
	} else {
		ctx.Note("log", fmt.Sprintf("认证日志: 检查 %d 个文件，成功登录 %d 条，失败来源 %d 个", len(files), len(accepts), len(failByIP)))
	}
}

func topUsers(m map[string]int) string {
	type kv struct {
		k string
		v int
	}
	var list []kv
	for k, v := range m {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].v != list[j].v {
			return list[i].v > list[j].v
		}
		return list[i].k < list[j].k
	})
	var parts []string
	for i, e := range list {
		if i >= 5 {
			break
		}
		parts = append(parts, fmt.Sprintf("%s(%d)", e.k, e.v))
	}
	return strings.Join(parts, ", ")
}

// checkWtmp 解析 /var/log/wtmp（Linux x86_64 utmp 记录 384 字节）。
func checkWtmp(ctx *Context) {
	root := ctx.Root
	data, err := root.ReadFile("/var/log/wtmp")
	if err != nil || len(data) < 384 {
		return
	}
	type login struct {
		user string
		host string
		line string
		ts   time.Time
	}
	var logins []login
	for off := 0; off+384 <= len(data); off += 384 {
		rec := data[off : off+384]
		utType := int16(binary.LittleEndian.Uint16(rec[0:2]))
		if utType != 7 { // USER_PROCESS
			continue
		}
		user := cstr(rec[44:76])
		host := cstr(rec[76:332])
		line := cstr(rec[8:40])
		sec := int64(int32(binary.LittleEndian.Uint32(rec[340:344])))
		if sec <= 0 {
			continue
		}
		logins = append(logins, login{user: user, host: host, line: line, ts: time.Unix(sec, 0)})
	}
	if len(logins) == 0 {
		return
	}
	cutoff := ctx.Now.AddDate(0, 0, -ctx.Cfg.LogDays)
	recent := 0
	rootRemote := []string{}
	for _, l := range logins {
		if l.ts.Before(cutoff) {
			continue
		}
		recent++
		if l.user == "root" && l.host != "" && l.host != ":0" && l.host != "localhost" && !strings.HasPrefix(l.host, ":") {
			rootRemote = append(rootRemote, fmt.Sprintf("%s@%s", l.host, l.ts.Format("01-02 15:04")))
		}
	}
	if len(rootRemote) > 0 {
		ctx.AddMITRE("log", model.Medium, fmt.Sprintf("近 %d 天存在 root 远程登录记录", ctx.Cfg.LogDays),
			"/var/log/wtmp", "来源: "+strings.Join(rootRemote, ", "),
			"核对是否为授权运维操作；非授权登录按失陷处置", "T1078")
	}
	ctx.Add("log", model.Info, "wtmp 登录统计", "/var/log/wtmp",
		fmt.Sprintf("近 %d 天登录会话 %d 次（总计 %d 条记录）", ctx.Cfg.LogDays, recent, len(logins)),
		"结合业务基线判断是否存在非工作时间/非常用 IP 登录")
}

func cstr(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		return string(b[:i])
	}
	return strings.TrimSpace(string(b))
}

var _ = strconv.Itoa
