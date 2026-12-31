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
		Title:  "持久化排查（cron / systemd / timer / drop-in / rc.local / profile / ld.so.preload / PAM）",
		Run:    runPersistenceCheck,
	})
}

// persistenceMaxSystemdFiles 单类 systemd 单元/drop-in 文件的检查上限，防止超大主机巡检无界展开。
const persistenceMaxSystemdFiles = 256

// checkSystemdExecLines 检查单元或 drop-in 中的 Exec 行。
// drop-in 可通过 "ExecStart=" 清空原命令再重新指定，是常见绕过主单元审查的持久化手法。
func checkSystemdExecLines(ctx *Context, f string, isDropIn bool, mitre string) {
	lines, err := ctx.Root.ReadLines(f)
	if err != nil {
		return
	}
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		lower := strings.ToLower(line)
		isExec := false
		for _, key := range []string{"execstart", "execstartpre", "execstartpost", "execstop"} {
			if strings.HasPrefix(lower, key) {
				isExec = true
				break
			}
		}
		if !isExec {
			continue
		}
		target := fmt.Sprintf("%s:%d", f, i+1)
		if isDropIn && strings.HasPrefix(lower, "execstart=") && strings.TrimSpace(line[len("execstart="):]) == "" {
			ctx.AddMITRE("persistence", model.Medium, "systemd drop-in 清空 ExecStart（可能覆盖主单元启动命令）",
				target, truncate(line, 240), "核对 drop-in 后续是否重新指定 ExecStart；未授权覆盖需立即移除", mitre)
			continue
		}
		hits := MatchSuspicious(line)
		suspiciousPath := false
		for _, p := range []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/home/", "/root/"} {
			if strings.Contains(line, p) {
				suspiciousPath = true
			}
		}
		if len(hits) > 0 {
			ctx.AddMITRE("persistence", model.High, "systemd Exec 包含可疑命令特征（"+strings.Join(hits, "、")+")",
				target, truncate(line, 240), "停用并删除该单元：systemctl disable --now <unit>，删除文件后 daemon-reload", mitre)
		} else if suspiciousPath {
			ctx.AddMITRE("persistence", model.Medium, "systemd Exec 指向用户可写/非常规目录", target,
				truncate(line, 240), "确认该服务来源；非必要迁移到 /usr/local/bin 等受控路径", mitre)
		}
	}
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
		checkSystemdExecLines(ctx, f, false, "T1543.002")
	}
	ctx.Note("persistence", fmt.Sprintf("systemd: 检查 %d 个 .service 单元", unitCount))

	// ---------- 2.5 systemd timer 与 drop-in 覆盖 ----------
	timerFiles := []string{}
	dropInFiles := []string{}
	for _, dir := range unitDirs {
		timerFiles = append(timerFiles, root.Glob(dir+"/*.timer")...)
		dropInFiles = append(dropInFiles, root.Glob(dir+"/*.service.d/*.conf")...)
		dropInFiles = append(dropInFiles, root.Glob(dir+"/*.timer.d/*.conf")...)
		dropInFiles = append(dropInFiles, root.Glob(dir+"/system/*.service.d/*.conf")...)
		dropInFiles = append(dropInFiles, root.Glob(dir+"/system/*.timer.d/*.conf")...)
	}
	timerChecked, dropInChecked := 0, 0
	seenExtra := map[string]bool{}
	for _, f := range timerFiles {
		if timerChecked >= persistenceMaxSystemdFiles {
			ctx.Note("persistence", "systemd .timer 检查达到上限，存在未覆盖单元")
			break
		}
		if seenExtra[f] || ctx.Excluded(f) {
			continue
		}
		seenExtra[f] = true
		timerChecked++
		info, err := root.Stat(f)
		if err == nil && ctx.IsRecent(info.ModTime()) && strings.HasPrefix(f, "/etc/systemd/system") {
			ctx.AddMITRE("persistence", model.Low, "systemd timer 近期被新增/修改", f,
				"修改时间 "+info.ModTime().Format("2006-01-02 15:04:05"),
				"确认该定时器来源及 Unit= 指向的目标单元", "T1053.006")
		}
		lines, err := root.ReadLines(f)
		if err != nil {
			continue
		}
		for i, raw := range lines {
			line := strings.TrimSpace(raw)
			lower := strings.ToLower(line)
			if !strings.HasPrefix(lower, "unit=") && !strings.HasPrefix(lower, "oncalendar=") &&
				!strings.HasPrefix(lower, "onbootsec=") && !strings.HasPrefix(lower, "onunitactivesec=") {
				continue
			}
			target := fmt.Sprintf("%s:%d", f, i+1)
			if hits := MatchSuspicious(line); len(hits) > 0 {
				ctx.AddMITRE("persistence", model.High, "systemd timer 配置含可疑命令/路径（"+strings.Join(hits, "、")+"）",
					target, truncate(line, 240), "停用并删除该 timer：systemctl disable --now <timer>", "T1053.006")
			} else if strings.HasPrefix(lower, "unit=") {
				for _, p := range []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/home/", "/root/"} {
					if strings.Contains(line, p) {
						ctx.AddMITRE("persistence", model.Medium, "systemd timer 指向用户可写/非常规目录的单元",
							target, truncate(line, 240), "确认定时器触发的服务来源；非必要移除", "T1053.006")
						break
					}
				}
			}
		}
	}
	for _, f := range dropInFiles {
		if dropInChecked >= persistenceMaxSystemdFiles {
			ctx.Note("persistence", "systemd drop-in 检查达到上限，存在未覆盖片段")
			break
		}
		if seenExtra[f] || ctx.Excluded(f) {
			continue
		}
		seenExtra[f] = true
		dropInChecked++
		info, err := root.Stat(f)
		if err == nil && ctx.IsRecent(info.ModTime()) && strings.HasPrefix(f, "/etc/systemd/system") {
			ctx.AddMITRE("persistence", model.Low, "systemd drop-in 近期被新增/修改", f,
				"修改时间 "+info.ModTime().Format("2006-01-02 15:04:05"),
				"确认覆盖来源及 ExecStart 是否被重新指定", "T1543.002")
		}
		checkSystemdExecLines(ctx, f, true, "T1543.002")
	}
	ctx.Note("persistence", fmt.Sprintf("systemd: 检查 %d 个 .timer、%d 个 drop-in 片段", timerChecked, dropInChecked))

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
