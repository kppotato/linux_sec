// Package model 定义巡检工具的核心数据结构：发现项、检查统计、报告。
package model

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severity 风险等级。
type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

// Order 返回等级排序权重（越小越严重）。
func (s Severity) Order() int {
	switch s {
	case Critical:
		return 0
	case High:
		return 1
	case Medium:
		return 2
	case Low:
		return 3
	default:
		return 4
	}
}

// Weight 返回扣分权重。
func (s Severity) Weight() int {
	switch s {
	case Critical:
		return 25
	case High:
		return 10
	case Medium:
		return 4
	case Low:
		return 1
	default:
		return 0
	}
}

// Label 返回中文标签。
func (s Severity) Label() string {
	switch s {
	case Critical:
		return "严重"
	case High:
		return "高危"
	case Medium:
		return "中危"
	case Low:
		return "低危"
	default:
		return "提示"
	}
}

// Finding 一条巡检发现。
type Finding struct {
	ID       string   `json:"id"`
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Target   string   `json:"target"`
	Evidence string   `json:"evidence"`
	Advice   string   `json:"advice"`
	MITRE    string   `json:"mitre,omitempty"`
	Refs     []string `json:"refs,omitempty"`
}

// CheckStat 单个检查项的运行统计。
type CheckStat struct {
	Name     string        `json:"name"`
	Title    string        `json:"title,omitempty"`
	Findings int           `json:"findings"`
	Elapsed  time.Duration `json:"elapsed_ns"`
	Skipped  bool          `json:"skipped,omitempty"`
	Note     string        `json:"note,omitempty"`
}

// Meta 报告元信息。
type Meta struct {
	Tool       string        `json:"tool"`
	Version    string        `json:"version"`
	Root       string        `json:"root"`
	Hostname   string        `json:"hostname"`
	OS         string        `json:"os,omitempty"`
	Kernel     string        `json:"kernel,omitempty"`
	StartedAt  time.Time     `json:"started_at"`
	FinishedAt time.Time     `json:"finished_at"`
	Duration   time.Duration `json:"duration_ns"`
	RecentDays int           `json:"recent_days"`
}

// Summary 各等级数量汇总。
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Total    int `json:"total"`
}

// Report 一次完整巡检的结果。
type Report struct {
	Meta     Meta        `json:"meta"`
	Summary  Summary     `json:"summary"`
	Score    int         `json:"score"`
	Grade    string      `json:"grade"`
	Stats    []CheckStat `json:"stats"`
	Findings []Finding   `json:"findings"`
}

// Add 追加发现项。
func (r *Report) Add(f Finding) {
	r.Findings = append(r.Findings, f)
}

// Finalize 汇总统计、排序并计算评分。
func (r *Report) Finalize() {
	s := Summary{}
	for _, f := range r.Findings {
		switch f.Severity {
		case Critical:
			s.Critical++
		case High:
			s.High++
		case Medium:
			s.Medium++
		case Low:
			s.Low++
		default:
			s.Info++
		}
	}
	s.Total = len(r.Findings)
	r.Summary = s

	// 排序：严重度升序（critical 在前），同级按 check、id、target 稳定排序。
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Severity.Order() != b.Severity.Order() {
			return a.Severity.Order() < b.Severity.Order()
		}
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Target < b.Target
	})

	score := 100
	score -= s.Critical*Critical.Weight() + s.High*High.Weight() + s.Medium*Medium.Weight() + s.Low*Low.Weight()
	if score < 0 {
		score = 0
	}
	r.Score = score
	r.Grade = gradeOf(score)
}

func gradeOf(score int) string {
	switch {
	case score >= 90:
		return "A（良好）"
	case score >= 75:
		return "B（一般）"
	case score >= 60:
		return "C（偏弱）"
	case score >= 40:
		return "D（高危）"
	default:
		return "E（失陷风险高）"
	}
}

// SeverityFromString 解析等级字符串。
func SeverityFromString(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "严重":
		return Critical
	case "high", "高", "高危":
		return High
	case "medium", "中", "中危":
		return Medium
	case "low", "低", "低危":
		return Low
	default:
		return Info
	}
}

// CheckName 工具函数：按 "check-id" 拼接发现项 ID。
func CheckName(check string, n int) string {
	return fmt.Sprintf("%s-%03d", check, n)
}
