package checks

import (
	"fmt"
	"os"
	"path"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func init() {
	Register(Check{
		Name:   "file",
		Prefix: "FILE",
		Title:  "文件与权限（SUID/SGID、全局可写、近期变更、临时目录可疑文件）",
		Run:    runFileCheck,
	})
}

func runFileCheck(ctx *Context) {
	root := ctx.Root
	// ---------- 1. SUID/SGID 扫描 ----------
	suidCount := 0
	suidFound := map[string]bool{}
	for _, dir := range ctx.Cfg.SUIDDirs {
		if !root.Exists(dir) {
			continue
		}
		_ = root.Walk(dir, fsutil.WalkOptions{MaxDepth: 5, SkipDirs: []string{"/proc", "/sys", "/dev"}}, func(logical string, e os.DirEntry) error {
			if ctx.Excluded(logical) {
				return nil
			}
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() {
				return nil
			}
			isSUID := info.Mode()&os.ModeSetuid != 0
			isSGID := info.Mode()&os.ModeSetgid != 0
			if !isSUID && !isSGID {
				return nil
			}
			suidCount++
			base := path.Base(logical)
			flag := ""
			if isSUID {
				flag = "SUID"
			}
			if isSGID {
				if flag != "" {
					flag += "+SGID"
				} else {
					flag = "SGID"
				}
			}
			inWritable := false
			for _, w := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/home/"} {
				if strings.HasPrefix(logical, w) {
					inWritable = true
					break
				}
			}
			// 非白名单 SUID/SGID。
			if !suidWhitelist[base] {
				key := logical
				if suidFound[key] {
					return nil
				}
				suidFound[key] = true
				sev := model.Medium
				title := "非常规 " + flag + " 可执行文件"
				if inWritable {
					sev = model.High
					title = "可写目录存在 " + flag + " 可执行文件"
				}
				ctx.AddMITRE("file", sev, title, logical,
					fmt.Sprintf("权限 %s，属主 uid=%d，大小 %d 字节", info.Mode().String(), fileUID(root, logical), info.Size()),
					"核对文件来源与用途（dpkg -S / rpm -qf）；无法说明来源则移除 SUID/SGID 位并隔离样本", "T1548.001")
			} else if inWritable {
				ctx.AddMITRE("file", model.High, "可写目录中的 SUID/SGID 文件（即使在白名单）", logical,
					fmt.Sprintf("权限 %s，属主 uid=%d", info.Mode().String(), fileUID(root, logical)),
					"可写目录不应存在 SUID 程序，立即移出并核查", "T1548.001")
			}
			return nil
		})
	}
	ctx.Note("file", fmt.Sprintf("SUID/SGID: 共扫描到 %d 个文件", suidCount))

	// ---------- 2. /etc 全局可写文件 ----------
	if root.Exists("/etc") {
		_ = root.Walk("/etc", fsutil.WalkOptions{MaxDepth: 2}, func(logical string, e os.DirEntry) error {
			if ctx.Excluded(logical) {
				return nil
			}
			info, err := e.Info()
			if err != nil {
				return nil
			}
			if info.IsDir() {
				return nil
			}
			if perm, ok := fsutil.Perm(root.Path(logical)); ok && perm.Perm()&0o002 != 0 {
				ctx.AddMITRE("file", model.Medium, "/etc 下存在全局可写文件", logical,
					"权限 "+perm.String(),
					"执行 chmod o-w "+logical+"，并排查是否被植入恶意配置", "T1222")
			}
			return nil
		})
	}

	// ---------- 3. 临时目录与 sticky 位 ----------
	for _, dir := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		info, err := root.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		// 仅在可读取 unix 权限位时判断 sticky 位（Windows 离线模式跳过）。
		if _, ok := fsutil.Perm(root.Path(dir)); ok && info.Mode()&os.ModeSticky == 0 {
			ctx.AddMITRE("file", model.Medium, "临时目录缺少 sticky 位", dir,
				"权限 "+info.Mode().String()+"（应含 t 位）",
				"执行 chmod 1777 "+dir, "T1222")
		}
	}

	// ---------- 4. 临时目录可疑文件 ----------
	for _, dir := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		if !root.Exists(dir) {
			continue
		}
		_ = root.Walk(dir, fsutil.WalkOptions{MaxDepth: 2}, func(logical string, e os.DirEntry) error {
			if ctx.Excluded(logical) {
				return nil
			}
			info, err := e.Info()
			if err != nil {
				return nil
			}
			base := path.Base(logical)
			lower := strings.ToLower(base)
			if info.IsDir() {
				// 隐藏目录（如 /tmp/.ICE-unix、.X11-unix 属正常，跳过常见项）。
				if strings.HasPrefix(base, ".") && base != ".ICE-unix" && base != ".X11-unix" && base != ".XIM-unix" && base != ".font-unix" && base != ".Test-unix" {
					ctx.AddMITRE("file", model.Medium, "临时目录存在隐藏目录", logical,
						fmt.Sprintf("权限 %s，修改时间 %s", info.Mode().String(), info.ModTime().Format("2006-01-02 15:04:05")),
						"确认目录来源与内容；非必要删除并排查其中是否藏有脚本/样本", "T1564.001")
				}
				return nil
			}
			if info.IsDir() {
				return nil
			}
			if knownMalwareNames[lower] || strings.Contains(lower, "xmrig") || strings.Contains(lower, "miner") || strings.Contains(lower, "kinsing") {
				ctx.AddMITRE("file", model.Critical, "临时目录存在疑似挖矿/后门文件", logical,
					fmt.Sprintf("权限 %s，大小 %d，修改时间 %s", info.Mode().String(), info.Size(), info.ModTime().Format("2006-01-02 15:04:05")),
					"隔离样本（sha256sum + 拷贝到取证目录）后删除，并排查进程与持久化", "T1496")
				return nil
			}
			perm, permOK := fsutil.Perm(root.Path(logical))
			isExec := permOK && perm.Perm()&0o111 != 0
			isScript := strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".pl")
			if isExec && ctx.IsRecent(info.ModTime()) {
				ctx.AddMITRE("file", model.High, "临时目录近期出现可执行文件", logical,
					fmt.Sprintf("权限 %s，大小 %d，修改时间 %s", info.Mode().String(), info.Size(), info.ModTime().Format("2006-01-02 15:04:05")),
					"确认是否运维临时文件；否则隔离样本并排查执行记录", "T1059")
			} else if isScript && ctx.IsRecent(info.ModTime()) {
				ctx.AddMITRE("file", model.Medium, "临时目录近期出现脚本文件", logical,
					fmt.Sprintf("权限 %s，大小 %d，修改时间 %s", info.Mode().String(), info.Size(), info.ModTime().Format("2006-01-02 15:04:05")),
					"查看脚本内容并确认来源", "T1059.004")
			}
			return nil
		})
	}

	// ---------- 5. 近期变更文件 ----------
	cutoff := ctx.RecentCutoff()
	recentTotal := 0
	var recentSamples []string
	for _, dir := range ctx.Cfg.RecentDirs {
		if !root.Exists(dir) {
			continue
		}
		_ = root.Walk(dir, fsutil.WalkOptions{MaxDepth: 2}, func(logical string, e os.DirEntry) error {
			if ctx.Excluded(logical) {
				return nil
			}
			info, err := e.Info()
			if err != nil || info.IsDir() {
				return nil
			}
			if info.ModTime().After(cutoff) && !info.ModTime().After(ctx.Now.Add(24*3600*1e9)) {
				recentTotal++
				if len(recentSamples) < 20 {
					recentSamples = append(recentSamples, fmt.Sprintf("%s(%s)", logical, info.ModTime().Format("01-02 15:04")))
				}
				// /etc 下近期新增的可执行文件更可疑。
				if strings.HasPrefix(logical, "/etc/") && info.Mode().Perm()&0o111 != 0 {
					ctx.AddMITRE("file", model.Medium, "/etc 下近期新增可执行文件", logical,
						fmt.Sprintf("权限 %s，修改时间 %s", info.Mode().String(), info.ModTime().Format("2006-01-02 15:04:05")),
						"确认文件来源（rpm -qf / dpkg -S），非软件包管理的可执行文件需重点排查", "T1547")
				}
			}
			return nil
		})
	}
	if recentTotal > 0 {
		ctx.Add("file", model.Info, fmt.Sprintf("近 %d 天内关键目录有 %d 个文件发生变更", ctx.Cfg.RecentDays, recentTotal),
			strings.Join(ctx.Cfg.RecentDirs, ", "),
			"示例: "+strings.Join(recentSamples, ", ")+"；完整清单可结合 find -mtime 核对",
			"与变更记录/发布记录比对，确认均为已知变更")
	}
}

func fileUID(root *fsutil.Root, logical string) int {
	if uid, ok := fsutil.UID(root.Path(logical)); ok {
		return uid
	}
	return -1
}
