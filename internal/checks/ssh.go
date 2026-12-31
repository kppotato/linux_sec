package checks

import (
	"fmt"
	"path"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func init() {
	Register(Check{
		Name:   "ssh",
		Prefix: "SSH",
		Title:  "SSH 配置与授权公钥（sshd_config / authorized_keys）",
		Run:    runSSHCheck,
	})
}

func runSSHCheck(ctx *Context) {
	root := ctx.Root
	// 1. sshd_config 主配置 + 片段。
	configFiles := []string{}
	if root.Exists("/etc/ssh/sshd_config") {
		configFiles = append(configFiles, "/etc/ssh/sshd_config")
	}
	configFiles = append(configFiles, root.Glob("/etc/ssh/sshd_config.d/*.conf")...)

	settings := map[string]string{}
	settingsFrom := map[string]string{}
	for _, f := range configFiles {
		if m, ok := fsutil.Perm(root.Path(f)); ok && fsutil.IsWorldWritable(m) {
			ctx.AddMITRE("ssh", model.High, "sshd 配置任意用户可写", f,
				"权限为 "+m.String(), "chmod 600 "+f+" 并审计配置是否被篡改", "T1098")
		}
		lines, err := root.ReadLines(f)
		if err != nil {
			continue
		}
		inMatch := false
		for i, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			key := strings.ToLower(fields[0])
			val := strings.TrimSpace(line[len(fields[0]):])
			if key == "match" {
				inMatch = true
				continue
			}
			if inMatch {
				continue // Match 块内的配置为条件生效，这里只取全局段
			}
			if _, exists := settings[key]; !exists { // sshd 采用首次出现的值
				settings[key] = val
				settingsFrom[key] = fmt.Sprintf("%s:%d", f, i+1)
			}
		}
	}

	if len(configFiles) == 0 {
		ctx.Note("ssh", "未发现 sshd 配置（可能未安装 openssh-server），跳过配置项检查")
	} else {
		// 未显式配置时按 OpenSSH 默认值评估。
		defaults := map[string]string{
			"permitrootlogin":        "prohibit-password",
			"passwordauthentication": "yes",
			"permitemptypasswords":   "no",
			"x11forwarding":          "no",
			"allowtcpforwarding":     "yes",
			"maxauthtries":           "6",
			"pubkeyauthentication":   "yes",
		}
		checkSSHSetting := func(key string, sev model.Severity, title, advice, mitre string, bad func(string) bool) {
			v, ok := settings[key]
			src := settingsFrom[key]
			implicit := false
			if !ok {
				v, ok = defaults[key]
				src = "/etc/ssh/sshd_config（未显式配置，按默认值）"
				implicit = true
			}
			if !ok {
				return
			}
			val := strings.ToLower(strings.TrimSpace(v))
			if bad(val) {
				t := title
				if implicit {
					t += "（未显式配置）"
				}
				ctx.AddMITRE("ssh", sev, t, src, key+" "+v, advice, mitre)
			}
		}

		checkSSHSetting("permitrootlogin", model.High, "SSH 允许 root 直接登录",
			"设置 PermitRootLogin no（或 prohibit-password），改用普通用户登录后 sudo", "T1078",
			func(v string) bool { return v == "yes" })
		checkSSHSetting("passwordauthentication", model.Medium, "SSH 开启口令认证",
			"设置 PasswordAuthentication no，仅允许公钥登录，降低爆破风险", "T1110",
			func(v string) bool { return v == "yes" })
		checkSSHSetting("permitemptypasswords", model.Critical, "SSH 允许空口令登录",
			"立即设置 PermitEmptyPasswords no 并重载 sshd", "T1078",
			func(v string) bool { return v == "yes" })
		checkSSHSetting("x11forwarding", model.Low, "SSH 开启 X11 转发",
			"设置 X11Forwarding no", "T1021.004",
			func(v string) bool { return v == "yes" })
		checkSSHSetting("allowtcpforwarding", model.Low, "SSH 允许 TCP 转发（可被用作隧道）",
			"如无业务需要设置 AllowTcpForwarding no", "T1572",
			func(v string) bool { return v == "yes" || v == "all" || v == "local" || v == "remote" })
		checkSSHSetting("maxauthtries", model.Low, "SSH 最大认证尝试次数偏大",
			"设置 MaxAuthTries 3~5", "T1110",
			func(v string) bool {
				n := 0
				fmt.Sscanf(v, "%d", &n)
				return n > 5
			})
		checkSSHSetting("pubkeyauthentication", model.Low, "SSH 关闭公钥认证",
			"建议开启公钥认证并关闭口令认证", "T1078",
			func(v string) bool { return v == "no" })

		if v, ok := settings["protocol"]; ok && strings.Contains(v, "1") {
			ctx.AddMITRE("ssh", model.Critical, "SSH 启用不安全的 Protocol 1", settingsFrom["protocol"],
				"Protocol "+v, "删除 Protocol 1 配置，仅使用 SSHv2", "T1040")
		}
		if v, ok := settings["port"]; ok && strings.TrimSpace(v) != "22" {
			ctx.Add("ssh", model.Info, "SSH 使用非默认端口", settingsFrom["port"], "Port "+v, "确认端口变更为运维已知行为，非变更需排查")
		}
	}

	// 2. authorized_keys 审计。
	entries, err := LoadPasswd(root)
	if err != nil {
		ctx.Note("ssh", "无法读取 /etc/passwd，跳过 authorized_keys 审计")
		return
	}
	type keyFile struct {
		logical string
		owner   string
	}
	seen := map[string]bool{}
	var files []keyFile
	for _, e := range entries {
		if e.Home == "" || !strings.HasPrefix(e.Home, "/") {
			continue
		}
		if ctx.Excluded(e.Home) {
			continue
		}
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			ak := path.Join(e.Home, ".ssh", name)
			if seen[ak] {
				continue
			}
			seen[ak] = true
			if root.Exists(ak) {
				files = append(files, keyFile{logical: ak, owner: e.Name})
			}
		}
	}
	// 兜底：passwd 未覆盖但存在常见目录。
	for _, extra := range []string{"/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2", "/home/*/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys2"} {
		for _, p := range root.Glob(extra) {
			if seen[p] {
				continue
			}
			seen[p] = true
			files = append(files, keyFile{logical: p, owner: "?"})
		}
	}

	totalKeys := 0
	for _, kf := range files {
		sshDir := path.Dir(kf.logical)
		if m, ok := fsutil.Perm(root.Path(sshDir)); ok && fsutil.IsWorldWritable(m) {
			ctx.AddMITRE("ssh", model.High, ".ssh 目录任意用户可写", sshDir,
				fmt.Sprintf("属主 %s，权限 %s", kf.owner, m.String()),
				"chmod 700 "+sshDir+"，防止他人写入授权公钥", "T1098.004")
		}
		if m, ok := fsutil.Perm(root.Path(kf.logical)); ok {
			if fsutil.IsWorldWritable(m) {
				ctx.AddMITRE("ssh", model.Critical, "authorized_keys 任意用户可写", kf.logical,
					fmt.Sprintf("属主 %s，权限 %s", kf.owner, m.String()),
					"chmod 600 "+kf.logical+"，并立即核查其中是否被植入陌生公钥", "T1098.004")
			} else if m.Perm()&0o077 != 0 {
				ctx.Add("ssh", model.Low, "authorized_keys 权限过宽", kf.logical,
					fmt.Sprintf("属主 %s，权限 %s（建议 0600）", kf.owner, m.String()),
					"chmod 600 "+kf.logical, "")
			}
		}
		if info, err := root.Stat(kf.logical); err == nil && ctx.IsRecent(info.ModTime()) {
			ctx.AddMITRE("ssh", model.Medium, "authorized_keys 近期被修改", kf.logical,
				fmt.Sprintf("属主 %s，修改时间 %s（近 %d 天内）", kf.owner, info.ModTime().Format("2006-01-02 15:04:05"), ctx.Cfg.RecentDays),
				"确认最近一次公钥变更为本人操作；否则删除陌生公钥并轮换口令", "T1098.004")
		}
		lines, err := root.ReadLines(kf.logical)
		if err != nil {
			continue
		}
		keyCount := 0
		for i, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			keyCount++
			lower := strings.ToLower(line)
			// 带 command= 强制命令的公钥 + 可疑载荷。
			if strings.Contains(lower, "command=") {
				for _, kw := range []string{"curl", "wget", "/dev/tcp", "bash -i", "nc ", "ncat", "python", "perl", "base64", "chmod", "/tmp/", "sh -c"} {
					if strings.Contains(lower, kw) {
						ctx.AddMITRE("ssh", model.High, "authorized_keys 含带可疑强制命令的公钥",
							fmt.Sprintf("%s:%d", kf.logical, i+1),
							truncate(line, 220), "删除该公钥，排查对应私钥来源与登录记录", "T1098.004")
						break
					}
				}
			}
		}
		totalKeys += keyCount
		if keyCount > 0 {
			ctx.Add("ssh", model.Info, "存在 SSH 授权公钥", kf.logical,
				fmt.Sprintf("属主 %s，公钥条数 %d", kf.owner, keyCount),
				"核对每条公钥对应的持有者，清理未知/过期公钥")
		}
	}
	ctx.Note("ssh", fmt.Sprintf("共检查 %d 个 authorized_keys 文件、%d 条公钥", len(files), totalKeys))

	// 3. SSH 登录时执行的脚本：/etc/ssh/sshrc 与用户 ~/.ssh/rc（常被忽略的持久化点）。
	loginScripts := []string{"/etc/ssh/sshrc"}
	for _, e := range entries {
		if e.Home == "" || !strings.HasPrefix(e.Home, "/") || ctx.Excluded(e.Home) {
			continue
		}
		loginScripts = append(loginScripts, path.Join(e.Home, ".ssh", "rc"))
	}
	for _, extra := range []string{"/etc/ssh/sshrc.d/*", "/root/.ssh/rc", "/home/*/.ssh/rc"} {
		loginScripts = append(loginScripts, root.Glob(extra)...)
	}
	seenScript := map[string]bool{}
	checkedScripts := 0
	for _, f := range loginScripts {
		if seenScript[f] || ctx.Excluded(f) || !root.Exists(f) {
			continue
		}
		seenScript[f] = true
		checkedScripts++
		if m, ok := fsutil.Perm(root.Path(f)); ok && fsutil.IsWorldWritable(m) {
			ctx.AddMITRE("ssh", model.High, "SSH 登录脚本任意用户可写", f,
				"权限为 "+m.String(), "chmod 600 "+f+" 并审计内容是否被植入命令", "T1546.004")
		}
		if info, err := root.Stat(f); err == nil && ctx.IsRecent(info.ModTime()) {
			ctx.AddMITRE("ssh", model.Medium, "SSH 登录脚本近期被修改", f,
				"修改时间 "+info.ModTime().Format("2006-01-02 15:04:05"),
				"确认修改来源；非本人变更需排查是否植入登录后命令", "T1546.004")
		}
		lines, err := root.ReadLines(f)
		if err != nil {
			continue
		}
		for i, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if hits := MatchSuspicious(line); len(hits) > 0 {
				ctx.AddMITRE("ssh", model.High, "SSH 登录脚本含可疑命令特征（"+strings.Join(hits, "、")+"）",
					fmt.Sprintf("%s:%d", f, i+1), truncate(line, 220),
					"确认脚本来源，删除可疑行并排查关联账户与登录记录", "T1546.004")
				break
			}
		}
	}
	ctx.Note("ssh", fmt.Sprintf("共检查 %d 个 SSH 登录脚本（sshrc / ~/.ssh/rc）", checkedScripts))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
