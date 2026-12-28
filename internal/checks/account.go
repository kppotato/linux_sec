package checks

import (
	"fmt"
	"strconv"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func init() {
	Register(Check{
		Name:   "account",
		Prefix: "ACC",
		Title:  "账号与口令安全（passwd / shadow / sudoers / login.defs）",
		Run:    runAccountCheck,
	})
}

func runAccountCheck(ctx *Context) {
	root := ctx.Root
	lines, err := root.ReadLines("/etc/passwd")
	if err != nil {
		ctx.Note("account", "无法读取 /etc/passwd，跳过账号检查: "+err.Error())
		return
	}
	entries := ParsePasswd(lines)

	// 1. 权限检查（仅真实系统或可读取 unix 权限位时）。
	if m, ok := fsutil.Perm(root.Path("/etc/passwd")); ok && fsutil.IsWorldWritable(m) {
		ctx.AddMITRE("account", model.Critical, "/etc/passwd 任意用户可写", "/etc/passwd",
			"权限为 "+m.String(), "执行 chmod 644 /etc/passwd 并排查是否被篡改", "T1222")
	}
	if m, ok := fsutil.Perm(root.Path("/etc/shadow")); ok {
		if fsutil.IsWorldWritable(m) {
			ctx.AddMITRE("account", model.Critical, "/etc/shadow 任意用户可写", "/etc/shadow",
				"权限为 "+m.String(), "执行 chmod 640 /etc/shadow 并立即排查口令是否被篡改", "T1222")
		} else if m.Perm()&0o004 != 0 {
			ctx.AddMITRE("account", model.High, "/etc/shadow 全局可读", "/etc/shadow",
				"权限为 "+m.String(), "执行 chmod 640 /etc/shadow（属主 root:shadow 或 root:root）", "T1003")
		}
	}

	// 2. UID 0 重复账号。
	uid0 := []string{}
	var loginUsers []string
	var sysLoginUsers []string
	for _, e := range entries {
		if e.UID == 0 {
			uid0 = append(uid0, fmt.Sprintf("%s(第%d行)", e.Name, e.LineNo))
			if e.Name != "root" {
				ctx.AddMITRE("account", model.Critical, "存在非 root 的 UID 0 账号",
					"/etc/passwd:"+strconv.Itoa(e.LineNo),
					fmt.Sprintf("账号 %s 的 UID=0，shell=%s，home=%s", e.Name, e.Shell, e.Home),
					"确认是否为后门账号；非必要立即 usermod -L 或 userdel 并修改其口令", "T1136")
			}
		}
		if e.Name == "root" {
			continue
		}
		if e.Passwd == "" {
			ctx.AddMITRE("account", model.Critical, "/etc/passwd 口令字段为空（免密登录）",
				fmt.Sprintf("/etc/passwd:%d", e.LineNo),
				fmt.Sprintf("账号 %s 的 passwd 字段为空，shell=%s", e.Name, e.Shell),
				"执行 passwd -l "+e.Name+" 或 usermod -p '!' "+e.Name+" 锁定账号", "T1078")
		}
		if IsLoginShell(e.Shell) {
			if e.UID >= 1000 {
				loginUsers = append(loginUsers, e.Name)
			} else if e.UID > 0 && e.UID < 1000 {
				sysLoginUsers = append(sysLoginUsers, fmt.Sprintf("%s(uid=%d,shell=%s)", e.Name, e.UID, e.Shell))
			}
		}
	}
	if len(sysLoginUsers) > 0 {
		ctx.AddMITRE("account", model.Medium, "系统账号被赋予可登录 shell",
			"/etc/passwd",
			"UID<1000 但 shell 可登录: "+strings.Join(sysLoginUsers, ", "),
			"确认是否为运维需要；非必要改为 /usr/sbin/nologin", "T1078")
	}
	if len(loginUsers) > 0 {
		ctx.Add("account", model.Info, "可登录的普通账号清单", "/etc/passwd",
			"UID>=1000 且可登录: "+strings.Join(loginUsers, ", "), "核对账号清单，清理长期不用/离职人员账号")
	}

	// 3. shadow 口令强度与空口令。
	shadowLines, serr := root.ReadLines("/etc/shadow")
	if serr != nil {
		ctx.Note("account", "无法读取 /etc/shadow（可能权限不足）: "+serr.Error())
	} else {
		shadow := ParseShadow(shadowLines)
		shellByUser := map[string]string{}
		for _, e := range entries {
			shellByUser[e.Name] = e.Shell
		}
		for _, s := range shadow {
			if ctx.WhitelistedUser(s.Name) && s.Name == "root" {
				// root 仅做空口令/弱算法检查，不做白名单跳过
			}
			status := ClassifyHash(s.Hash)
			shell, known := shellByUser[s.Name]
			login := known && IsLoginShell(shell)
			switch status {
			case HashEmpty:
				sev := model.Critical
				if !login {
					sev = model.Medium
				}
				ctx.AddMITRE("account", sev, "账号口令哈希为空（空口令）",
					fmt.Sprintf("/etc/shadow:%d", s.LineNo),
					fmt.Sprintf("账号 %s 的 shadow 哈希为空，shell=%s", s.Name, shell),
					"立即设置强口令或锁定账号：passwd -l "+s.Name, "T1078")
			case HashWeakDES:
				ctx.AddMITRE("account", model.High, "账号使用 DES(弱)口令哈希",
					fmt.Sprintf("/etc/shadow:%d", s.LineNo),
					fmt.Sprintf("账号 %s 的哈希长度 13，无 $ 前缀，判定为传统 DES crypt", s.Name),
					"使用 passwd 重新设置口令，改用 yescrypt/sha512", "T1110")
			case HashWeakMD5:
				ctx.AddMITRE("account", model.Medium, "账号使用 MD5($1$)口令哈希",
					fmt.Sprintf("/etc/shadow:%d", s.LineNo),
					fmt.Sprintf("账号 %s 的哈希前缀为 $1$", s.Name),
					"重新设置口令并切换为 yescrypt/sha512", "T1110")
			case HashWeakSHA1:
				ctx.AddMITRE("account", model.Low, "账号使用 SHA1($5$)口令哈希",
					fmt.Sprintf("/etc/shadow:%d", s.LineNo),
					fmt.Sprintf("账号 %s 的哈希前缀为 $5$", s.Name),
					"条件允许时迁移到 sha512/yescrypt", "T1110")
			}
			// 口令长期未更换（仅对可登录账号）。
			if login && status != HashLocked && status != HashEmpty && s.LastChg > 0 {
				if days := DaysSince(s.LastChg, ctx.Now); days > 365 {
					ctx.AddMITRE("account", model.Low, "账号口令超过一年未更换",
						fmt.Sprintf("/etc/shadow:%d", s.LineNo),
						fmt.Sprintf("账号 %s 上次修改口令为 %d 天前", s.Name, days),
						"核对是否为长期不用的僵尸账号，必要时锁定", "T1078")
				}
			}
		}
	}

	// 4. sudoers 与 sudoers.d。
	checkSudoers(ctx)

	// 5. /etc/login.defs 口令策略。
	checkLoginDefs(ctx)
}

func checkSudoers(ctx *Context) {
	root := ctx.Root
	files := []string{}
	if root.Exists("/etc/sudoers") {
		files = append(files, "/etc/sudoers")
	}
	files = append(files, root.Glob("/etc/sudoers.d/*")...)
	if len(files) == 0 {
		ctx.Note("account", "未发现 /etc/sudoers 或 /etc/sudoers.d")
		return
	}
	for _, f := range files {
		info, err := root.Stat(f)
		if err != nil || info.IsDir() {
			continue
		}
		// 权限：sudoers 应为 0440 且属主 root。
		if m, ok := fsutil.Perm(root.Path(f)); ok {
			if fsutil.IsWorldWritable(m) {
				ctx.AddMITRE("account", model.Critical, "sudoers 配置任意用户可写", f,
					"权限为 "+m.String(), "执行 chmod 440 "+f+"，并审计其中内容是否被植入提权规则", "T1548")
			} else if m.Perm()&0o077 != 0 {
				ctx.Add("account", model.Medium, "sudoers 配置权限过宽", f,
					"权限为 "+m.String()+"（应为 0440）", "执行 chmod 440 "+f, "")
			}
		}
		lines, err := root.ReadLines(f)
		if err != nil {
			continue
		}
		for i, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Defaults") {
				continue
			}
			upper := strings.ToUpper(line)
			// 跳过别名定义行。
			if strings.HasPrefix(upper, "USER_ALIAS") || strings.HasPrefix(upper, "RUNAS_ALIAS") ||
				strings.HasPrefix(upper, "HOST_ALIAS") || strings.HasPrefix(upper, "CMND_ALIAS") {
				continue
			}
			target := fmt.Sprintf("%s:%d", f, i+1)
			if strings.Contains(upper, "NOPASSWD") {
				ctx.AddMITRE("account", model.High, "sudoers 存在 NOPASSWD 免密提权规则", target,
					strings.TrimSpace(line), "确认是否必要；删除 NOPASSWD，改用需要口令的 sudo 授权", "T1548.003")
			} else if strings.Contains(line, "ALL=(ALL") || strings.Contains(line, "ALL=(ALL:ALL)") {
				ctx.AddMITRE("account", model.Medium, "sudoers 授予完整 root 权限", target,
					strings.TrimSpace(line), "遵循最小权限原则收敛 sudo 授权命令", "T1548.003")
			}
			// 可疑提权命令：编辑器/解释器可直接逃逸为 root shell。
			for _, kw := range []string{"/bin/bash", "/bin/sh", "vi ", "vim ", "less ", "more ", "find ", "awk ", "python", "perl", "nmap", "tar ", "cp ", "tee "} {
				if strings.Contains(line, kw) && strings.Contains(upper, "ALL") {
					ctx.AddMITRE("account", model.High, "sudoers 授权可逃逸为 root 的命令", target,
						strings.TrimSpace(line), "移除该规则，避免通过编辑器/解释器参数逃逸获得 root shell", "T1548.003")
					break
				}
			}
		}
	}
}

func checkLoginDefs(ctx *Context) {
	root := ctx.Root
	lines, err := root.ReadLines("/etc/login.defs")
	if err != nil {
		ctx.Note("account", "未找到 /etc/login.defs")
		return
	}
	kv := map[string]string{}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			kv[fields[0]] = fields[1]
		}
	}
	if v, ok := kv["PASS_MAX_DAYS"]; ok {
		if n, err := strconv.Atoi(v); err == nil {
			if n <= 0 || n > 90 {
				ctx.Add("account", model.Medium, "口令最长有效期过长或永不过期", "/etc/login.defs",
					"PASS_MAX_DAYS="+v+"（建议 <= 90）", "将 PASS_MAX_DAYS 调整为 90 以内", "")
			}
		}
	}
	if v, ok := kv["PASS_MIN_LEN"]; ok {
		if n, err := strconv.Atoi(v); err == nil && n < 8 {
			ctx.Add("account", model.Medium, "口令最小长度不足", "/etc/login.defs",
				"PASS_MIN_LEN="+v+"（建议 >= 8）", "将 PASS_MIN_LEN 调整为 8 及以上", "")
		}
	}
	if v, ok := kv["PASS_MIN_DAYS"]; ok {
		if n, err := strconv.Atoi(v); err == nil && n < 1 {
			ctx.Add("account", model.Low, "允许立即重复修改口令", "/etc/login.defs",
				"PASS_MIN_DAYS="+v+"（建议 >= 1）", "设置 PASS_MIN_DAYS 1", "")
		}
	}
	if v, ok := kv["UMASK"]; ok {
		if v != "027" && v != "077" && v != "0027" && v != "0077" {
			ctx.Add("account", model.Low, "默认 UMASK 偏宽松", "/etc/login.defs",
				"UMASK="+v+"（建议 027 或 077）", "将 UMASK 调整为 027", "")
		}
	}
}
