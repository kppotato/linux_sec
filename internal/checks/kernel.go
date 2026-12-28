package checks

import (
	"fmt"
	"os"
	"path"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func init() {
	Register(Check{
		Name:   "kernel",
		Prefix: "KRN",
		Title:  "内核与系统加固（内核模块、sysctl、PID 1）",
		Run:    runKernelCheck,
	})
}

// 已知的恶意/研究型内核模块名称。
var suspiciousModules = map[string]bool{
	"diamorphine": true, "reptile": true, "suterusu": true, "adore": true, "adore-ng": true,
	"knark": true, "enyelkm": true, "override": true, "jynx": true, "jynx2": true,
	"azazel": true, "beurk": true, "kbeast": true, "rootkit": true, "m0dule": true,
	"hide": true, "hidden": true, "hacksys": true, "notroot": true, "cormorant": true,
}

func runKernelCheck(ctx *Context) {
	root := ctx.Root

	// ---------- 1. 内核模块 ----------
	if lines, err := root.ReadLines("/proc/modules"); err == nil {
		count := 0
		for _, line := range lines {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			name := fields[0]
			count++
			lower := strings.ToLower(name)
			flagged := false
			for bad := range suspiciousModules {
				if lower == bad || strings.Contains(lower, bad) {
					flagged = true
					break
				}
			}
			if flagged {
				ctx.AddMITRE("kernel", model.Critical, "疑似 Rootkit 内核模块已加载", "/proc/modules",
					fmt.Sprintf("模块 %s，大小 %s，引用计数 %s", name, fields[1], fields[2]),
					"不重启主机前提下先取证（lsmod、/sys/module/"+name+"、dmesg），再安排隔离与重启清理", "T1014")
				continue
			}
			// 模块在 /sys/module 下无对应目录，可能被隐藏。
			if root.Exists("/sys/module") && !root.Exists("/sys/module/"+name) {
				ctx.AddMITRE("kernel", model.Medium, "内核模块在 /sys/module 下无对应条目（疑似隐藏）", "/proc/modules",
					"模块 "+name+" 已加载但 /sys/module/"+name+" 不存在",
					"使用已知干净内核/工具离线比对 /proc/modules 与 /sys/module，必要时重启进入救援环境", "T1014")
			}
		}
		ctx.Note("kernel", fmt.Sprintf("内核模块: %d 个", count))
	} else {
		ctx.Note("kernel", "未发现 /proc/modules，跳过内核模块检查")
	}

	// ---------- 2. sysctl 关键加固项 ----------
	readSysctl := func(key string) string {
		p := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
		if v, err := root.ReadString(p); err == nil {
			return strings.TrimSpace(v)
		}
		return ""
	}
	if v := readSysctl("kernel.randomize_va_space"); v != "" && v != "2" {
		ctx.AddMITRE("kernel", model.Low, "ASLR 未完全开启", "/proc/sys/kernel/randomize_va_space",
			"当前值 "+v+"（建议 2）", "执行 sysctl -w kernel.randomize_va_space=2 并写入 /etc/sysctl.d/", "T1068")
	}
	if v := readSysctl("kernel.kptr_restrict"); v == "0" {
		ctx.Add("kernel", model.Low, "内核指针未限制读取", "/proc/sys/kernel/kptr_restrict",
			"当前值 0", "执行 sysctl -w kernel.kptr_restrict=1，避免 /proc/kallsyms 泄露内核地址", "")
	}
	if v := readSysctl("net.ipv4.conf.all.rp_filter"); v == "0" {
		ctx.Add("kernel", model.Low, "未开启源地址反向路径校验", "/proc/sys/net/ipv4/conf/all/rp_filter",
			"当前值 0", "设置 net.ipv4.conf.all.rp_filter=1（或 2）", "")
	}
	if v := readSysctl("kernel.dmesg_restrict"); v == "0" {
		ctx.Add("kernel", model.Low, "dmesg 对非特权用户开放", "/proc/sys/kernel/dmesg_restrict",
			"当前值 0", "设置 kernel.dmesg_restrict=1", "")
	}

	// ---------- 3. PID 1 合法性 ----------
	if root.IsLive() {
		if exe, err := os.Readlink(root.Path("/proc/1/exe")); err == nil {
			base := path.Base(strings.TrimSuffix(exe, " (deleted)"))
			switch base {
			case "systemd", "init", "init.sysvinit", "docker-init", "tini", "runit", "s6-svscan", "openrc-init", "busybox", "launchd":
				// 正常
			default:
				ctx.AddMITRE("kernel", model.Medium, "PID 1 不是常见 init 进程", "/proc/1/exe",
					"PID 1 exe="+exe+"（name="+base+"）",
					"确认是否为容器内自定义入口进程；若在物理机上需高度怀疑 init 被替换", "T1036")
			}
		}
	}

	// ---------- 4. 关键文件完整性（基础特征） ----------
	// /etc/passwd、/etc/shadow、/etc/sudoers 等近期被修改且无软件包管理记录，仅做提示。
	if info, err := root.Stat("/etc/passwd"); err == nil && ctx.IsRecent(info.ModTime()) {
		ctx.Add("kernel", model.Low, "/etc/passwd 近期被修改", "/etc/passwd",
			"修改时间 "+info.ModTime().Format("2006-01-02 15:04:05"),
			"确认最近一次账号变更为本人操作（useradd/usermod/passwd），否则排查后门账号", "")
	}
}
