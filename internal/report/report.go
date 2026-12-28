// Package report 负责巡检结果的终端、JSON、Markdown 输出。
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// ANSI 颜色。
const (
	ansiReset   = "\033[0m"
	ansiBold    = "\033[1m"
	ansiRed     = "\033[31m"
	ansiGreen   = "\033[32m"
	ansiYellow  = "\033[33m"
	ansiBlue    = "\033[34m"
	ansiMagenta = "\033[35m"
	ansiCyan    = "\033[36m"
	ansiGray    = "\033[90m"
)

func sevColor(sev model.Severity) string {
	switch sev {
	case model.Critical:
		return ansiBold + ansiRed
	case model.High:
		return ansiRed
	case model.Medium:
		return ansiYellow
	case model.Low:
		return ansiCyan
	default:
		return ansiGray
	}
}

// RenderText 输出终端可读报告。
func RenderText(w io.Writer, rep *model.Report, color, verbose bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + ansiReset
	}

	line := strings.Repeat("=", 78)
	sub := strings.Repeat("-", 78)
	fmt.Fprintln(w, c(ansiBold, line))
	fmt.Fprintf(w, "%s  %s v%s  Linux 主机安全巡检报告\n", " ", rep.Meta.Tool, rep.Meta.Version)
	fmt.Fprintln(w, c(ansiBold, line))
	fmt.Fprintf(w, "  主机名 : %s\n", rep.Meta.Hostname)
	if rep.Meta.OS != "" {
		fmt.Fprintf(w, "  系统   : %s\n", rep.Meta.OS)
	}
	if rep.Meta.Kernel != "" {
		fmt.Fprintf(w, "  内核   : %s\n", rep.Meta.Kernel)
	}
	fmt.Fprintf(w, "  根目录 : %s\n", rep.Meta.Root)
	fmt.Fprintf(w, "  时间   : %s  耗时 %s\n", rep.Meta.StartedAt.Format("2006-01-02 15:04:05"), rep.Meta.Duration.Round(time.Millisecond))
	fmt.Fprintln(w, sub)

	scoreColor := ansiGreen
	if rep.Score < 75 {
		scoreColor = ansiYellow
	}
	if rep.Score < 60 {
		scoreColor = ansiRed
	}
	fmt.Fprintf(w, "  安全评分: %s  等级: %s\n", c(ansiBold+scoreColor, fmt.Sprintf("%d / 100", rep.Score)), rep.Grade)
	fmt.Fprintf(w, "  %s 严重 %d  %s 高危 %d  %s 中危 %d  %s 低危 %d  %s 提示 %d  合计 %d\n",
		c(ansiBold+ansiRed, "●"), rep.Summary.Critical,
		c(ansiRed, "●"), rep.Summary.High,
		c(ansiYellow, "●"), rep.Summary.Medium,
		c(ansiCyan, "●"), rep.Summary.Low,
		c(ansiGray, "●"), rep.Summary.Info,
		rep.Summary.Total)
	fmt.Fprintln(w, sub)

	if len(rep.Findings) == 0 {
		fmt.Fprintln(w, "  未发现任何风险项。")
	}
	lastSev := model.Severity("")
	for _, f := range rep.Findings {
		if f.Severity != lastSev {
			lastSev = f.Severity
			fmt.Fprintf(w, "\n  %s\n", c(ansiBold+sevColor(f.Severity), fmt.Sprintf("【%s】", strings.ToUpper(string(f.Severity))+" / "+f.Severity.Label())))
		}
		fmt.Fprintf(w, "  %s %s %s\n", c(sevColor(f.Severity), "["+f.Severity.Label()+"]"), c(ansiBold, f.ID), f.Title)
		fmt.Fprintf(w, "        目标: %s\n", f.Target)
		if f.Evidence != "" {
			fmt.Fprintf(w, "        证据: %s\n", f.Evidence)
		}
		if f.Advice != "" {
			fmt.Fprintf(w, "        建议: %s\n", f.Advice)
		}
		if f.MITRE != "" {
			fmt.Fprintf(w, "        ATT&CK: %s\n", f.MITRE)
		}
		if verbose && len(f.Refs) > 0 {
			fmt.Fprintf(w, "        参考: %s\n", strings.Join(f.Refs, " ; "))
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintln(w, sub)
	fmt.Fprintln(w, "  检查项执行情况:")
	for _, s := range rep.Stats {
		status := fmt.Sprintf("%d 项", s.Findings)
		if s.Skipped {
			status = "部分跳过"
		}
		fmt.Fprintf(w, "    - %-12s %-8s %s\n", s.Name, status, s.Note)
	}
	fmt.Fprintln(w, c(ansiBold, line))
}

// WriteJSON 写 JSON 报告。
func WriteJSON(path string, rep *model.Report) error {
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// WriteMarkdown 写 Markdown 报告。
func WriteMarkdown(path string, rep *model.Report) error {
	var b strings.Builder
	m := rep.Meta
	fmt.Fprintf(&b, "# %s 巡检报告\n\n", m.Tool)
	fmt.Fprintf(&b, "- **主机名**: %s\n", m.Hostname)
	if m.OS != "" {
		fmt.Fprintf(&b, "- **系统**: %s\n", m.OS)
	}
	if m.Kernel != "" {
		fmt.Fprintf(&b, "- **内核**: %s\n", m.Kernel)
	}
	fmt.Fprintf(&b, "- **扫描根目录**: `%s`\n", m.Root)
	fmt.Fprintf(&b, "- **巡检时间**: %s（耗时 %s）\n", m.StartedAt.Format("2006-01-02 15:04:05"), m.Duration.Round(time.Millisecond))
	fmt.Fprintf(&b, "- **工具版本**: v%s\n\n", m.Version)

	fmt.Fprintf(&b, "## 总体结论\n\n")
	fmt.Fprintf(&b, "**安全评分：%d / 100　等级：%s**\n\n", rep.Score, rep.Grade)
	b.WriteString("| 严重 | 高危 | 中危 | 低危 | 提示 | 合计 |\n|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d |\n\n", rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low, rep.Summary.Info, rep.Summary.Total)

	b.WriteString("## 检查项执行情况\n\n| 检查项 | 发现数 | 说明 |\n|---|---:|---|\n")
	for _, s := range rep.Stats {
		note := strings.ReplaceAll(s.Note, "|", "\\|")
		fmt.Fprintf(&b, "| %s (`%s`) | %d | %s |\n", s.Title, s.Name, s.Findings, note)
	}
	b.WriteString("\n")

	b.WriteString("## 风险清单\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("未发现风险项。\n")
	}
	for _, sev := range []model.Severity{model.Critical, model.High, model.Medium, model.Low, model.Info} {
		var list []model.Finding
		for _, f := range rep.Findings {
			if f.Severity == sev {
				list = append(list, f)
			}
		}
		if len(list) == 0 {
			continue
		}
		fmt.Fprintf(&b, "### %s / %s（%d 项）\n\n", strings.ToUpper(string(sev)), sev.Label(), len(list))
		for _, f := range list {
			fmt.Fprintf(&b, "#### %s %s\n\n", f.ID, f.Title)
			fmt.Fprintf(&b, "- **目标**: `%s`\n", f.Target)
			if f.Evidence != "" {
				fmt.Fprintf(&b, "- **证据**: %s\n", mdEscape(f.Evidence))
			}
			if f.Advice != "" {
				fmt.Fprintf(&b, "- **建议**: %s\n", mdEscape(f.Advice))
			}
			if f.MITRE != "" {
				fmt.Fprintf(&b, "- **ATT&CK**: %s\n", f.MITRE)
			}
			if len(f.Refs) > 0 {
				fmt.Fprintf(&b, "- **参考**: %s\n", strings.Join(f.Refs, " ; "))
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("---\n\n> 本报告由 linux_Sentinel_Sec 自动生成，结论需结合业务基线与人工复核。\n")
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

func mdEscape(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}

// SummaryLine 返回一行摘要（用于通知/日志）。
func SummaryLine(rep *model.Report) string {
	return fmt.Sprintf("score=%d grade=%s critical=%d high=%d medium=%d low=%d info=%d total=%d",
		rep.Score, rep.Grade, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium,
		rep.Summary.Low, rep.Summary.Info, rep.Summary.Total)
}
