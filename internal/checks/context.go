// Package checks 实现各类主机安全巡检项。
package checks

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/config"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// Check 一个巡检项。
type Check struct {
	Name   string
	Prefix string // 发现项编号前缀，如 ACC
	Title  string
	Run    func(ctx *Context)
}

var registry []Check

// Register 注册检查项。
func Register(c Check) {
	registry = append(registry, c)
}

// All 返回按注册顺序排列的检查项。
func All() []Check {
	out := make([]Check, len(registry))
	copy(out, registry)
	return out
}

// Context 巡检上下文，负责收集发现项。
type Context struct {
	Root *fsutil.Root
	Cfg  *config.Config
	Now  time.Time

	findings []model.Finding
	seq      map[string]int
	counts   map[string]int
	notes    map[string][]string
}

// NewContext 创建上下文。
func NewContext(root *fsutil.Root, cfg *config.Config, now time.Time) *Context {
	return &Context{
		Root:   root,
		Cfg:    cfg,
		Now:    now,
		seq:    map[string]int{},
		counts: map[string]int{},
		notes:  map[string][]string{},
	}
}

// Add 追加一条发现项（自动编号，超过单检查上限时截断）。
// mitre 可选，传入时记录 ATT&CK 编号。
func (c *Context) Add(check string, sev model.Severity, title, target, evidence, advice string, mitre ...string) {
	f := model.Finding{
		Check:    check,
		Severity: sev,
		Title:    title,
		Target:   target,
		Evidence: evidence,
		Advice:   advice,
	}
	if len(mitre) > 0 {
		f.MITRE = mitre[0]
	}
	c.add(f)
}

// AddMITRE 追加带 ATT&CK 编号的发现项。
func (c *Context) AddMITRE(check string, sev model.Severity, title, target, evidence, advice, mitre string) {
	c.add(model.Finding{
		Check:    check,
		Severity: sev,
		Title:    title,
		Target:   target,
		Evidence: evidence,
		Advice:   advice,
		MITRE:    mitre,
	})
}

// AddRefs 追加带参考链接的发现项。
func (c *Context) AddRefs(check string, sev model.Severity, title, target, evidence, advice string, refs []string) {
	c.add(model.Finding{
		Check:    check,
		Severity: sev,
		Title:    title,
		Target:   target,
		Evidence: evidence,
		Advice:   advice,
		Refs:     refs,
	})
}

func (c *Context) add(f model.Finding) {
	if f.Check == "" {
		return
	}
	limit := c.Cfg.MaxFindingsPerCheck
	if limit <= 0 {
		limit = 200
	}
	if c.counts[f.Check] >= limit {
		c.counts[f.Check]++
		return
	}
	c.counts[f.Check]++
	c.seq[f.Check]++
	f.ID = fmt.Sprintf("%s-%03d", prefixOf(f.Check), c.seq[f.Check])
	c.findings = append(c.findings, f)
}

func prefixOf(check string) string {
	for _, c := range registry {
		if c.Name == check {
			if c.Prefix != "" {
				return c.Prefix
			}
			return strings.ToUpper(check)
		}
	}
	if len(check) >= 3 {
		return strings.ToUpper(check[:3])
	}
	return strings.ToUpper(check)
}

// Note 记录检查项的补充说明（如跳过原因、统计信息）。
func (c *Context) Note(check, note string) {
	if note == "" {
		return
	}
	c.notes[check] = append(c.notes[check], note)
}

// Truncated 返回某检查项被截断的数量（0 表示未截断）。
func (c *Context) Truncated(check string) int {
	limit := c.Cfg.MaxFindingsPerCheck
	if limit <= 0 {
		limit = 200
	}
	emitted := 0
	for _, f := range c.findings {
		if f.Check == check {
			emitted++
		}
	}
	if c.counts[check] > emitted {
		return c.counts[check] - emitted
	}
	return 0
}

// Findings 返回已收集的发现项。
func (c *Context) Findings() []model.Finding {
	out := make([]model.Finding, len(c.findings))
	copy(out, c.findings)
	return out
}

// Notes 返回某检查项的说明。
func (c *Context) Notes(check string) []string {
	return c.notes[check]
}

// WhitelistedUser 判断用户是否在白名单中。
func (c *Context) WhitelistedUser(user string) bool {
	return config.Contains(c.Cfg.WhitelistUsers, user)
}

// WhitelistedIP 判断 IP 是否在白名单中。
func (c *Context) WhitelistedIP(ip string) bool {
	return config.Contains(c.Cfg.WhitelistIPs, ip)
}

// RecentCutoff 返回“近期”时间阈值。
func (c *Context) RecentCutoff() time.Time {
	return c.Now.AddDate(0, 0, -c.Cfg.RecentDays)
}

// IsRecent 判断修改时间是否落在近期窗口内。
func (c *Context) IsRecent(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	return t.After(c.RecentCutoff()) && !t.After(c.Now.Add(24*time.Hour))
}

// Excluded 判断路径是否被排除。
func (c *Context) Excluded(logical string) bool {
	return config.HasPrefixAny(logical, c.Cfg.ExcludePaths)
}

// SortedKeys 返回 map 的有序键。
func SortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
