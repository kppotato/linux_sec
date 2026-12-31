// Package server 实现服务端：接收 Agent 上报、落盘存储、提供 REST API 与 Web 展示。
package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// Store 基于文件的报告存储（零外部依赖，单进程安全）。
type Store struct {
	mu      sync.RWMutex
	dir     string
	agents  map[string]*model.AgentInfo
	index   []model.ReportIndex
	maxKeep int
	online  time.Duration
}

// NewStore 打开/初始化数据目录。
func NewStore(dir string, maxKeepPerAgent int, onlineWindow time.Duration) (*Store, error) {
	if err := ensurePrivateDirectory(dir, 0o700); err != nil {
		return nil, fmt.Errorf("服务端数据目录不安全: %w", err)
	}
	if err := ensurePrivateDirectory(filepath.Join(dir, "reports"), 0o755); err != nil {
		return nil, err
	}
	if maxKeepPerAgent <= 0 {
		maxKeepPerAgent = 50
	}
	if onlineWindow <= 0 {
		onlineWindow = 15 * time.Minute
	}
	s := &Store{
		dir:     dir,
		agents:  map[string]*model.AgentInfo{},
		maxKeep: maxKeepPerAgent,
		online:  onlineWindow,
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) agentsFile() string { return filepath.Join(s.dir, "agents.json") }
func (s *Store) indexFile() string  { return filepath.Join(s.dir, "index.json") }
func (s *Store) reportFile(agentID, reportID string) string {
	return filepath.Join(s.dir, "reports", safeName(agentID), safeName(reportID)+".json")
}

func (s *Store) load() error {
	if data, err := os.ReadFile(s.agentsFile()); err == nil {
		var list []model.AgentInfo
		if err := json.Unmarshal(data, &list); err != nil {
			return fmt.Errorf("解析 agents.json 失败: %w", err)
		}
		for i := range list {
			a := list[i]
			s.agents[a.ID] = &a
		}
	}
	if data, err := os.ReadFile(s.indexFile()); err == nil {
		if err := json.Unmarshal(data, &s.index); err != nil {
			return fmt.Errorf("解析 index.json 失败: %w", err)
		}
	}
	return nil
}

func (s *Store) flushLocked() error {
	agents := make([]model.AgentInfo, 0, len(s.agents))
	for _, a := range s.agents {
		agents = append(agents, *a)
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].ID < agents[j].ID })
	if data, err := json.MarshalIndent(agents, "", "  "); err != nil {
		return err
	} else if err := atomicWrite(s.agentsFile(), data); err != nil {
		return err
	}
	if data, err := json.MarshalIndent(s.index, "", "  "); err != nil {
		return err
	} else if err := atomicWrite(s.indexFile(), data); err != nil {
		return err
	}
	return nil
}

// SaveReport 保存上报，更新 Agent 档案与索引。
func (s *Store) SaveReport(rep *model.AgentReport) (*model.ReportIndex, error) {
	if rep == nil || rep.AgentID == "" || rep.Report == nil {
		return nil, fmt.Errorf("无效上报：缺少 agent_id 或 report")
	}
	if rep.ReportID == "" {
		rep.ReportID = fmt.Sprintf("%s-%s", rep.AgentID, rep.SentAt.Format("20060102-150405"))
	}
	if rep.SentAt.IsZero() {
		rep.SentAt = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// 主机身份绑定：已有 Agent 档案的 machine_id 与本次上报不一致时拒绝，防止凭据跨主机挪用。
	if existing, ok := s.agents[rep.AgentID]; ok {
		if mid := strings.TrimSpace(rep.System.MachineID); mid != "" && existing.MachineID != "" && existing.MachineID != mid {
			return nil, fmt.Errorf("主机身份不匹配：上报 machine_id 与已绑定值不一致，拒绝上报")
		}
	}

	if err := os.MkdirAll(filepath.Dir(s.reportFile(rep.AgentID, rep.ReportID)), 0o755); err != nil {
		return nil, err
	}
	data, err := json.Marshal(rep)
	if err != nil {
		return nil, err
	}
	if err := atomicWrite(s.reportFile(rep.AgentID, rep.ReportID), data); err != nil {
		return nil, err
	}

	// 更新 Agent 档案。
	now := time.Now()
	a, ok := s.agents[rep.AgentID]
	if !ok {
		a = &model.AgentInfo{ID: rep.AgentID, FirstSeen: now}
		s.agents[rep.AgentID] = a
	}
	a.Hostname = rep.System.Hostname
	if a.Hostname == "" {
		a.Hostname = rep.AgentID
	}
	a.Runtime = rep.Runtime
	a.System = rep.System
	a.Tags = rep.Tags
	a.Containers = rep.Containers
	a.Events = rep.Events
	a.LastSeen = rep.SentAt
	a.ServerReceivedAt = now
	if mid := strings.TrimSpace(rep.System.MachineID); mid != "" && a.MachineID == "" {
		a.MachineID = mid
	}
	a.LastReportID = rep.ReportID
	a.LastReportAt = rep.SentAt
	a.LastScore = rep.Report.Score
	a.LastGrade = rep.Report.Grade
	a.LastSummary = rep.Report.Summary
	a.ReportCount++

	idx := model.ReportIndex{
		ReportID:   rep.ReportID,
		AgentID:    rep.AgentID,
		SentAt:     rep.SentAt,
		Trigger:    rep.Trigger,
		Score:      rep.Report.Score,
		Grade:      rep.Report.Grade,
		Summary:    rep.Report.Summary,
		DurationMs: rep.Report.Meta.Duration.Milliseconds(),
	}
	s.index = append(s.index, idx)
	s.pruneLocked(rep.AgentID)
	if err := s.flushLocked(); err != nil {
		return nil, err
	}
	return &idx, nil
}

// pruneLocked 保留每个 Agent 最近 maxKeep 份报告，删除旧文件与索引。
func (s *Store) pruneLocked(agentID string) {
	var keepIdx []model.ReportIndex
	var drop []model.ReportIndex
	count := 0
	for i := len(s.index) - 1; i >= 0; i-- {
		if s.index[i].AgentID != agentID {
			continue
		}
		if count < s.maxKeep {
			count++
			keepIdx = append(keepIdx, s.index[i])
		} else {
			drop = append(drop, s.index[i])
		}
	}
	if len(drop) == 0 {
		return
	}
	// 反转 keepIdx 保持时间升序。
	for i, j := 0, len(keepIdx)-1; i < j; i, j = i+1, j-1 {
		keepIdx[i], keepIdx[j] = keepIdx[j], keepIdx[i]
	}
	var out []model.ReportIndex
	kept := map[string]bool{}
	for _, k := range keepIdx {
		kept[k.ReportID] = true
	}
	for _, x := range s.index {
		if x.AgentID == agentID && !kept[x.ReportID] {
			continue
		}
		out = append(out, x)
	}
	s.index = out
	for _, d := range drop {
		_ = os.Remove(s.reportFile(d.AgentID, d.ReportID))
	}
}

// GetReport 读取完整报告。
func (s *Store) GetReport(agentID, reportID string) (*model.AgentReport, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if agentID == "" {
		for _, idx := range s.index {
			if idx.ReportID == reportID {
				agentID = idx.AgentID
				break
			}
		}
	}
	if agentID == "" {
		return nil, os.ErrNotExist
	}
	data, err := os.ReadFile(s.reportFile(agentID, reportID))
	if err != nil {
		return nil, err
	}
	var rep model.AgentReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

// ListAgents 返回 Agent 列表（带在线状态）。
func (s *Store) ListAgents() []model.AgentInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.agentsLocked()
}

func (s *Store) agentsLocked() []model.AgentInfo {
	out := make([]model.AgentInfo, 0, len(s.agents))
	now := time.Now()
	for _, a := range s.agents {
		cp := *a
		cp.Online = now.Sub(a.LastSeen) <= s.online
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].ID < out[j].ID
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

// GetAgent 返回单个 Agent 信息。
func (s *Store) GetAgent(id string) (model.AgentInfo, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.agents[id]
	if !ok {
		return model.AgentInfo{}, false
	}
	cp := *a
	cp.Online = time.Since(a.LastSeen) <= s.online
	return cp, true
}

// ListReports 返回某 Agent 的报告索引（按时间倒序）；agentID 为空返回全部。
func (s *Store) ListReports(agentID string) []model.ReportIndex {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []model.ReportIndex
	for _, idx := range s.index {
		if agentID == "" || idx.AgentID == agentID {
			out = append(out, idx)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SentAt.After(out[j].SentAt) })
	return out
}

// LatestReport 返回某 Agent 最新一份完整报告。
func (s *Store) LatestReport(agentID string) (*model.AgentReport, error) {
	idx := s.ListReports(agentID)
	if len(idx) == 0 {
		return nil, os.ErrNotExist
	}
	return s.GetReport(agentID, idx[0].ReportID)
}

// Overview 汇总总览数据。
func (s *Store) Overview() model.Overview {
	s.mu.RLock()
	agents := s.agentsLocked()
	s.mu.RUnlock()

	ov := model.Overview{
		AgentsTotal:  len(agents),
		RuntimeCount: map[string]int{},
		CheckHits:    map[string]int{},
		Agents:       agents,
		GeneratedAt:  time.Now(),
	}
	scoreSum := 0
	scored := 0
	for _, a := range agents {
		if a.Online {
			ov.Online++
		} else {
			ov.Offline++
		}
		rt := a.Runtime.Type
		if rt == "" {
			rt = "unknown"
		}
		ov.RuntimeCount[rt]++
		ov.ContainersTotal += len(a.Containers)
		ov.EventsTotal += len(a.Events)
		if a.LastReportID != "" {
			scoreSum += a.LastScore
			scored++
		}
		ov.Summary.Critical += a.LastSummary.Critical
		ov.Summary.High += a.LastSummary.High
		ov.Summary.Medium += a.LastSummary.Medium
		ov.Summary.Low += a.LastSummary.Low
		ov.Summary.Info += a.LastSummary.Info
		ov.Summary.Total += a.LastSummary.Total
	}
	if scored > 0 {
		ov.AvgScore = float64(int(float64(scoreSum)/float64(scored)*10+0.5)) / 10
	}

	// 汇总每台主机最新报告中的发现项。
	var recent []model.RecentFinding
	for _, a := range agents {
		if a.LastReportID == "" {
			continue
		}
		rep, err := s.GetReport(a.ID, a.LastReportID)
		if err != nil || rep.Report == nil {
			continue
		}
		for _, f := range rep.Report.Findings {
			ov.CheckHits[f.Check]++
			if f.Severity == model.Critical || f.Severity == model.High {
				recent = append(recent, model.RecentFinding{
					AgentID: a.ID, Hostname: a.Hostname, Runtime: a.Runtime.Type,
					ReportID: a.LastReportID, Finding: f, SeenAt: rep.SentAt,
				})
			}
		}
	}
	sort.Slice(recent, func(i, j int) bool {
		if recent[i].Finding.Severity.Order() != recent[j].Finding.Severity.Order() {
			return recent[i].Finding.Severity.Order() < recent[j].Finding.Severity.Order()
		}
		return recent[i].SeenAt.After(recent[j].SeenAt)
	})
	if len(recent) > 30 {
		recent = recent[:30]
	}
	ov.Recent = recent
	return ov
}

// SearchFindings 跨主机检索发现项（基于各主机最新报告）。
func (s *Store) SearchFindings(severity, check, agentID, query string, limit int) []model.RecentFinding {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	agents := s.ListAgents()
	var out []model.RecentFinding
	q := strings.ToLower(strings.TrimSpace(query))
	for _, a := range agents {
		if agentID != "" && a.ID != agentID {
			continue
		}
		if a.LastReportID == "" {
			continue
		}
		rep, err := s.GetReport(a.ID, a.LastReportID)
		if err != nil || rep.Report == nil {
			continue
		}
		for _, f := range rep.Report.Findings {
			if severity != "" && string(f.Severity) != strings.ToLower(severity) {
				continue
			}
			if check != "" && f.Check != check {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(f.Title+f.Target+f.Evidence+f.Advice), q) {
				continue
			}
			out = append(out, model.RecentFinding{
				AgentID: a.ID, Hostname: a.Hostname, Runtime: a.Runtime.Type,
				ReportID: a.LastReportID, Finding: f, SeenAt: rep.SentAt,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Finding.Severity.Order() != out[j].Finding.Severity.Order() {
			return out[i].Finding.Severity.Order() < out[j].Finding.Severity.Order()
		}
		return out[i].SeenAt.After(out[j].SeenAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// atomicWrite writes through an exclusive same-directory temporary file, fsyncs its contents,
// atomically renames it over the destination, then fsyncs the parent directory.
func atomicWrite(path string, data []byte) error {
	return atomicWritePrivate(path, data)
}

func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "unknown"
	}
	return out
}
