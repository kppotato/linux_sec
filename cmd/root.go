// Package cmd 提供命令行入口。
package cmd

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/config"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
	"mtime.com/linux_Sentinel_Sec/internal/report"
	"mtime.com/linux_Sentinel_Sec/internal/scan"
)

// Options 命令行参数。
type Options struct {
	Root        string
	ConfigPath  string
	JSONOut     string
	MDOut       string
	OutDir      string
	Only        string
	Skip        string
	MinSeverity string
	RecentDays  int
	NoColor     bool
	Verbose     bool
	ListChecks  bool
	ShowVersion bool
}

// Execute 解析参数并执行巡检。
func Execute(args []string) int {
	fs := flag.NewFlagSet("linux_Sentinel_Sec", flag.ContinueOnError)
	var opt Options
	fs.StringVar(&opt.Root, "root", "", "扫描根目录，默认 /（真实系统）；离线分析时可指向采集包解包目录")
	fs.StringVar(&opt.ConfigPath, "config", "config.yaml", "配置文件路径")
	fs.StringVar(&opt.JSONOut, "json", "", "输出 JSON 报告到指定文件")
	fs.StringVar(&opt.MDOut, "md", "", "输出 Markdown 报告到指定文件")
	fs.StringVar(&opt.OutDir, "out-dir", "", "报告输出目录，自动生成 report-<时间戳>.json/.md")
	fs.StringVar(&opt.Only, "only", "", "仅运行指定检查项，逗号分隔，如 account,ssh")
	fs.StringVar(&opt.Skip, "skip", "", "跳过指定检查项，逗号分隔")
	fs.StringVar(&opt.MinSeverity, "min-severity", "info", "终端展示的最低等级: critical/high/medium/low/info")
	fs.IntVar(&opt.RecentDays, "recent-days", 0, "覆盖配置中的近期变更天数窗口")
	fs.BoolVar(&opt.NoColor, "no-color", false, "关闭终端彩色输出")
	fs.BoolVar(&opt.Verbose, "verbose", false, "输出更多细节（参考链接、检查项说明）")
	fs.BoolVar(&opt.ListChecks, "list-checks", false, "列出全部检查项后退出")
	fs.BoolVar(&opt.ShowVersion, "version", false, "显示版本后退出")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "linux_Sentinel_Sec v%s —— Linux 主机安全基线巡检与入侵排查工具\n\n用法:\n  linux_Sentinel_Sec [参数]\n\n参数:\n", scan.Version)
		fs.PrintDefaults()
		fmt.Fprintln(os.Stderr, "\n示例:\n  linux_Sentinel_Sec                          # 扫描本机并输出终端报告\n  linux_Sentinel_Sec --json r.json --md r.md # 同时输出 JSON 与 Markdown\n  linux_Sentinel_Sec --root /data/collect --only account,ssh,persistence\n  linux_Sentinel_Sec --skip process,file --no-color")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if opt.ListChecks {
		for _, line := range scan.CheckNames() {
			fmt.Println(line)
		}
		return 0
	}
	if opt.ShowVersion {
		fmt.Printf("linux_Sentinel_Sec v%s\n", scan.Version)
		return 0
	}

	cfg, err := config.Load(opt.ConfigPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] 加载配置失败: %v\n", err)
		return 1
	}
	if opt.RecentDays > 0 {
		cfg.RecentDays = opt.RecentDays
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] 配置无效: %v\n", err)
		return 1
	}

	only := splitList(opt.Only)
	skip := splitList(opt.Skip)
	// 校验检查项名称。
	known := map[string]bool{}
	for _, c := range scan.CheckNames() {
		name := strings.Fields(c)[0]
		known[name] = true
	}
	for _, n := range append(append([]string{}, only...), skip...) {
		if !known[n] {
			fmt.Fprintf(os.Stderr, "[ERROR] 未知检查项: %s（可用 --list-checks 查看）\n", n)
			return 2
		}
	}

	root := fsutil.NewRoot(opt.Root)
	if !root.IsLive() {
		info, err := os.Stat(root.Dir())
		if err != nil || !info.IsDir() {
			fmt.Fprintf(os.Stderr, "[ERROR] 根目录不存在或不是目录: %s\n", root.Dir())
			return 1
		}
	}

	rep := scan.Run(scan.Options{Root: root, Cfg: cfg, Only: only, Skip: skip, Now: time.Now()})

	// 终端输出。
	minSev := model.SeverityFromString(opt.MinSeverity)
	color := !opt.NoColor && isTerminal(os.Stdout)
	display := filterBySeverity(rep, minSev)
	report.RenderText(os.Stdout, display, color, opt.Verbose)

	// 文件输出。
	if opt.OutDir != "" {
		if err := os.MkdirAll(opt.OutDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] 创建输出目录失败: %v\n", err)
			return 1
		}
		stamp := time.Now().Format("20060102-150405")
		if opt.JSONOut == "" {
			opt.JSONOut = filepath.Join(opt.OutDir, "report-"+stamp+".json")
		}
		if opt.MDOut == "" {
			opt.MDOut = filepath.Join(opt.OutDir, "report-"+stamp+".md")
		}
	}
	if opt.JSONOut != "" {
		if err := report.WriteJSON(opt.JSONOut, rep); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] 写 JSON 失败: %v\n", err)
			return 1
		}
		fmt.Printf("[OK] JSON 报告已写入: %s\n", opt.JSONOut)
	}
	if opt.MDOut != "" {
		if err := report.WriteMarkdown(opt.MDOut, rep); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] 写 Markdown 失败: %v\n", err)
			return 1
		}
		fmt.Printf("[OK] Markdown 报告已写入: %s\n", opt.MDOut)
	}

	// 退出码：存在高危及以上返回 3，中危及以下返回 0。
	if rep.Summary.Critical > 0 || rep.Summary.High > 0 {
		return 3
	}
	return 0
}

func splitList(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func filterBySeverity(rep *model.Report, min model.Severity) *model.Report {
	if min == model.Info {
		return rep
	}
	cp := *rep
	cp.Findings = nil
	for _, f := range rep.Findings {
		if f.Severity.Order() <= min.Order() {
			cp.Findings = append(cp.Findings, f)
		}
	}
	return &cp
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
