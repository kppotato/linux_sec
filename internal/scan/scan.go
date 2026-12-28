// Package scan 负责调度检查项并生成报告。
package scan

import (
	"fmt"
	"os"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/checks"
	"mtime.com/linux_Sentinel_Sec/internal/config"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// Version 工具版本号。
const Version = "1.0.0"

// Options 巡检运行参数。
type Options struct {
	Root  *fsutil.Root
	Cfg   *config.Config
	Only  []string // 仅运行指定检查项
	Skip  []string // 跳过指定检查项
	Now   time.Time
}

// Select 判断检查项是否被选中。
func Select(name string, only, skip []string) bool {
	if len(only) > 0 && !config.Contains(only, name) {
		return false
	}
	if config.Contains(skip, name) {
		return false
	}
	return true
}

// Run 执行巡检并返回报告。
func Run(opt Options) *model.Report {
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	cfg := opt.Cfg
	if cfg == nil {
		cfg = config.Default()
	}
	root := opt.Root
	if root == nil {
		root = fsutil.NewRoot("")
	}

	ctx := checks.NewContext(root, cfg, now)
	start := time.Now()

	only := append([]string{}, opt.Only...)
	only = append(only, cfg.EnabledChecks...)
	skip := append([]string{}, opt.Skip...)
	skip = append(skip, cfg.DisabledChecks...)

	var stats []model.CheckStat
	for _, c := range checks.All() {
		if !Select(c.Name, only, skip) {
			continue
		}
		t0 := time.Now()
		c.Run(ctx)
		elapsed := time.Since(t0)
		note := strings.Join(ctx.Notes(c.Name), "；")
		stats = append(stats, model.CheckStat{
			Name:    c.Name,
			Title:   c.Title,
			Elapsed: elapsed,
			Note:    note,
		})
	}

	rep := &model.Report{
		Meta: model.Meta{
			Tool:       "linux_Sentinel_Sec",
			Version:    Version,
			Root:       displayRoot(root),
			Hostname:   hostname(root),
			OS:         osRelease(root),
			Kernel:     kernelRelease(root),
			StartedAt:  start,
			FinishedAt: time.Now(),
			Duration:   time.Since(start),
			RecentDays: cfg.RecentDays,
		},
		Findings: ctx.Findings(),
		Stats:    stats,
	}
	// 统计每个检查项的发现数。
	counts := map[string]int{}
	for _, f := range rep.Findings {
		counts[f.Check]++
	}
	for i := range rep.Stats {
		rep.Stats[i].Findings = counts[rep.Stats[i].Name]
		if strings.Contains(rep.Stats[i].Note, "跳过") {
			rep.Stats[i].Skipped = true
		}
	}
	rep.Finalize()
	return rep
}

func displayRoot(root *fsutil.Root) string {
	if root.IsLive() {
		return "/ (live)"
	}
	return root.Dir()
}

func hostname(root *fsutil.Root) string {
	if h, err := root.ReadString("/etc/hostname"); err == nil {
		if h = strings.TrimSpace(h); h != "" {
			return h
		}
	}
	if h, err := os.Hostname(); err == nil {
		return h
	}
	return "unknown"
}

func osRelease(root *fsutil.Root) string {
	lines, err := root.ReadLines("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "PRETTY_NAME=") {
			v := strings.TrimPrefix(l, "PRETTY_NAME=")
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

func kernelRelease(root *fsutil.Root) string {
	if v, err := root.ReadString("/proc/sys/kernel/osrelease"); err == nil {
		return strings.TrimSpace(v)
	}
	return ""
}

// CheckNames 返回所有已注册检查项名称。
func CheckNames() []string {
	var names []string
	for _, c := range checks.All() {
		names = append(names, fmt.Sprintf("%-12s %s", c.Name, c.Title))
	}
	return names
}
