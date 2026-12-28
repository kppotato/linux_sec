package checks

import (
	"fmt"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func init() {
	Register(Check{
		Name:   "persistence",
		Prefix: "PER",
		Title:  "持久化排查（cron / systemd / rc.local / profile / ld.so.preload / PAM）",
		Run:    runPersistenceCheck,
	})
}

func runPersistenceCheck(ctx *Context) {
	root := ctx.Root

	// ---------- 1. cron ----------
	cronFiles := []string{}
	for _, p := range []string{"/etc/crontab", "/etc/anacrontab"} {
		if root.Exists(p) {
			cronFiles = append(cronFiles, p)
		}
	}
	for _, g := range []string{"/etc/cron.d/*", "/var/spool/cron/*", "/var/spool/cron/crontabs/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*"} {
		for _, f := range root.Glob(g) {
			if info, err := root.Stat(f); err == nil && !info.IsDir() {
				cronFiles = append(cronFiles, f)
			}
		}
	}
	cronEntries := 0
	for _, f := range cronFiles {
		if ctx.Excluded(f) {
			continue
		}
		if m, ok := fsutil.Perm(root.Path(f)); ok && fsutil.IsWorldWritable(m) {
			ctx.AddMITRE("persistence", model.Critical, "cron 文件任意用户可写", f,
				"权限为 "+m.String(), "chmod 600/644 "+f+" 并审计内容是否被植入任务", "T1053.003")
		}
		if info, err := root.Stat(f); err == nil && ctx.IsRecent(info.ModTime()) && strings.HasPrefix(f, "/etc/cron") {
			ctx.AddMITRE("persistence", model.Low, "cron 配置近期被修改", f,
				"修改时间 "+info.ModTime().Format("2006-01-02 15:04:05"),
				"确认变更来源；非本人变更需重点排查", "T1053.003")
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
			// 环境变量行跳过
			if strings.Contains(line, "=") && !strings.ContainsAny(line, " \t") {
				continue
			}
			cronEntries++
			target := fmt.Sprintf("%s:%d", f, i+1)
			if hits := MatchSuspicious(line); len(hits) > 0 {
				sev := model.High
				for _, h := range hits {
					if strings.Contains(h, "反弹") || strings.Contains(h, "挖矿") || strings.Contains(h, "Base64") || strings.Contains(h, "下载") {
						sev = model.Critical
					}
				}
				ctx.AddMITRE("persistence", sev, "cron 任务包含可疑命令特征（"+strings.Join(hits, "、")+")",
					target, truncate(line, 240),
					"立即注释/删除该任务，溯源其写入时间与来源，并检查对应脚本内容", "T1053.003")
				continue
			}
			// 从非常规目录执行脚本。
			if strings.Contains(line, "/tmp/") || strings.Contains(line, "/dev/shm/") || strings.Contains(line, "/var/tmp/") {
				ctx.AddMITRE("persistence", model.High, "cron 任务引用可写目录脚本", target,
					truncate(line, 240), "将脚本迁移到 /usr/local/sbin 等受控目录并限制权限", "T1053.003")
			}
		}
	}
	ctx.Note("persistence", fmt.Sprintf("cron: 检查 %d 个文件、%d 条任务", len(cronFiles), cronEntries))

	// ---------- 2. systemd ----------
	unitDirs := []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/system"}
	unitCount := 0
	unitFiles := []string{}
	for _, dir := range unitDirs {
		unitFiles = append(unitFiles, root.Glob(dir+"/*.service")...)
		unitFiles = append(unitFiles, root.Glob(dir+"/system/*.service")...)
	}
	seenUnit := map[string]bool{}
	for _, f := range unitFiles {
		if seenUnit[f] || ctx.Excluded(f) {
			continue
		}
		seenUnit[f] = true
		unitCount++
		info, err := root.Stat(f)
		if err != nil {
			continue
		}
		if ctx.IsRecent(info.ModTime()) && strings.HasPrefix(f, "/etc/systemd/system") {
			ctx.AddMITRE("persistence", model.Low, "systemd 单元近期被新增/修改", f,
				"修改时间 "+info.ModTime().Format("2006-01-02 15:04:05"),
				"确认单元来源；非本人操作需检查 ExecStart 是否指向异常程序", "T1543.002")
		}
		lines, err := root.ReadLines(f)
		if err != nil {
			continue
		}
		for i, raw := range lines {
			line := strings.TrimSpace(raw)
			lower := strings.ToLower(line)
			if !strings.HasPrefix(lower, "execstart") && !strings.HasPrefix(lower, "execstartpre") &&
				!strings.HasPrefix(lower, "execstartpost") && !strings.HasPrefix(lower, "execstop") {
				continue
			}
			target := fmt.Sprintf("%s:%d", f, i+1)
			hits := MatchSuspicious(line)
			suspiciousPath := false
			for _, p := range []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/home/", "/root/"} {
				if strings.Contains(line, p) {
					suspiciousPath = true
				}
			}
			if len(hits) > 0 {
				ctx.AddMITRE("persistence", model.High, "systemd Exec 包含可疑命令特征（"+strings.Join(hits, "、")+")",
					target, truncate(line, 240), "停用并删除该单元：systemctl disable --now <unit>，删除文件后 daemon-reload", "T1543.002")
			} else if suspiciousPath {
				ctx.AddMITRE("persistence", model.Medium, "systemd Exec 指向用户可写/非常规目录", target,
					truncate(line, 240), "确认该服务来源；非必要迁移到 /usr/local/bin 等受控路径", "T1543.002")
			}
		}
	}
	ctx.Note("persistence", fmt.Sprintf("systemd: 检查 %d 个 .service 单元", unitCount))

	// ---------- 3. rc.local 与 profile 脚本 ----------
	shellFiles := []string{"/etc/rc.local", "/etc/rc.d/rc.local", "/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/environment", "/root/.bashrc", "/root/.bash_profile", "/root/.profile"}
	for _, g := range []string{"/etc/profile.d/*.sh", "/home/*/.bashrc", "/home/*/.bash_profile", "/home/*/.profile"} {
		shellFiles = append(shellFiles, root.Glob(g)...)
	}
	for _, f := range shellFiles {
		if ctx.Excluded(f) || !root.Exists(f) {
			continue
		}
		lines, err := root.ReadLines(f)
		if err != nil {
			continue
		}
		flagged := false
		for i, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if hits := MatchSuspicious(line); len(hits) > 0 {
				flagged = true
				ctx.AddMITRE("persistence", model.High, "启动/登录脚本含可疑命令特征（"+strings.Join(hits, "、")+")",
					fmt.Sprintf("%s:%d", f, i+1), truncate(line, 240),
					"确认脚本来源，删除恶意行并排查同批次写入的其他文件", "T1546.004")
			}
		}
		if info, err := root.Stat(f); err == nil && ctx.IsRecent(info.ModTime()) && strings.HasPrefix(f, "/etc/") {
			ctx.AddMITRE("persistence", model.Low, "系统启动/登录脚本近期被修改", f,
				"修改时间 "+info.ModTime().Format("2006-01-02 15:04:05"),
				"确认变更来源", "T1546.004")
		}
		_ = flagged
	}

	// ---------- 4. ld.so.preload ----------
	if root.Exists("/etc/ld.so.preload") {
		content, err := root.ReadString("/etc/ld.so.preload")
		trimmed := strings.TrimSpace(content)
		if err == nil && trimmed != "" {
			ctx.AddMITRE("persistence", model.Critical, "/etc/ld.so.preload 非空（疑似用户态 Rootkit）",
				"/etc/ld.so.preload", truncate(trimmed, 240),
				"备份内容后清空该文件，提取其中 .so 样本做逆向分析，并排查所有进程 LD_PRELOAD", "T1574.006")
		}
	}

	// ---------- 5. PAM ----------
	pamFiles := root.Glob("/etc/pam.d/*")
	for _, f := range pamFiles {
		lines, err := root.ReadLines(f)
		if err != nil {
			continue
		}
		for i, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			lower := strings.ToLower(line)
			if strings.Contains(lower, "pam_exec.so") {
				ctx.AddMITRE("persistence", model.High, "PAM 配置调用 pam_exec.so（可执行外部脚本）",
					fmt.Sprintf("%s:%d", f, i+1), truncate(line, 200),
					"确认 pam_exec 调用的脚本路径与内容，非必要删除该行", "T1556.003")
			}
		}
	}

}
