package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
	"mtime.com/linux_Sentinel_Sec/internal/scan"
)

const (
	// anomalyResolveMisses 连续多少轮未再检出同一异常，视为已恢复。
	anomalyResolveMisses = 3
	// anomalyStateTTL 本地已恢复状态保留时长（超过后从本地状态表清理）。
	anomalyStateTTL = 30 * 24 * time.Hour
)

// anomalyState Agent 本地维护的异常状态（按指纹去重）。
type anomalyState struct {
	Fingerprint  string           `json:"fingerprint"`
	Status       string           `json:"status"` // active / resolved
	Rule         string           `json:"rule"`
	Check        string           `json:"check,omitempty"`
	Severity     model.Severity   `json:"severity"`
	Title        string           `json:"title"`
	Target       string           `json:"target,omitempty"`
	Detail       string           `json:"detail,omitempty"`
	Advice       string           `json:"advice,omitempty"`
	MITRE        string           `json:"mitre,omitempty"`
	Chain        []model.ProcNode `json:"chain,omitempty"`
	FirstSeen    time.Time        `json:"first_seen"`
	LastSeen     time.Time        `json:"last_seen"`
	LastReported time.Time        `json:"last_reported,omitempty"`
	ResolvedAt   time.Time        `json:"resolved_at,omitempty"`
	Count        int              `json:"count"`
	Misses       int              `json:"misses,omitempty"`
}

// Tracker 本地异常状态机：相同指纹的异常只上报一次，连续 3 轮消失后上报恢复，
// 恢复后再次出现视为再次发生重新上报。状态保存在 <state-dir>/anomalies.json。
type Tracker struct {
	path   string
	states map[string]*anomalyState
}

// NewTracker 创建/加载本地异常状态。
func NewTracker(stateDir string) *Tracker {
	t := &Tracker{
		path:   filepath.Join(stateDir, "anomalies.json"),
		states: map[string]*anomalyState{},
	}
	if data, err := os.ReadFile(t.path); err == nil {
		var list []*anomalyState
		if err := json.Unmarshal(data, &list); err == nil {
			for _, st := range list {
				if st != nil && st.Fingerprint != "" {
					t.states[st.Fingerprint] = st
				}
			}
		}
	}
	return t
}

// Observe 将本轮巡检结果与本地异常状态对比，返回需要上报的事件（open/resolve）与当前活动异常数。
func (t *Tracker) Observe(rep *model.AgentReport, now time.Time) (events []model.AnomalyEvent, activeCount int) {
	if now.IsZero() {
		now = time.Now()
	}
	candidates := collectCandidates(rep)
	fps := make([]string, 0, len(candidates))
	for fp := range candidates {
		fps = append(fps, fp)
	}
	sort.Strings(fps)

	for _, fp := range fps {
		c := candidates[fp]
		st, ok := t.states[fp]
		switch {
		case !ok:
			// 新异常：上报一次。
			st = c
			st.Status = "active"
			st.FirstSeen = now
			st.LastSeen = now
			st.LastReported = now
			st.Count = 1
			st.Misses = 0
			t.states[fp] = st
			events = append(events, stateToEvent(st, "open", now))
		case st.Status == "resolved":
			// 已恢复后再次出现：视为再次发生，重新上报。
			st.Status = "active"
			st.ResolvedAt = time.Time{}
			st.FirstSeen = now
			st.LastSeen = now
			st.LastReported = now
			st.Count = 1
			st.Misses = 0
			st.Rule, st.Check, st.Severity, st.Title = c.Rule, c.Check, c.Severity, c.Title
			st.Target, st.Detail, st.Advice, st.MITRE, st.Chain = c.Target, c.Detail, c.Advice, c.MITRE, c.Chain
			events = append(events, stateToEvent(st, "open", now))
		default:
			// 活动异常仍存在：只更新本地状态，不重复上报。
			st.LastSeen = now
			st.Count++
			st.Misses = 0
			if c.Detail != "" {
				st.Detail = c.Detail
			}
			if c.Target != "" {
				st.Target = c.Target
			}
			if len(c.Chain) > 0 {
				st.Chain = c.Chain
			}
		}
	}

	// 本轮未再出现的活动异常：累计缺失轮次，连续 3 轮后标记恢复并上报 resolve。
	var missing []string
	for fp, st := range t.states {
		if st.Status != "active" {
			continue
		}
		if _, ok := candidates[fp]; ok {
			continue
		}
		missing = append(missing, fp)
	}
	sort.Strings(missing)
	for _, fp := range missing {
		st := t.states[fp]
		st.Misses++
		if st.Misses >= anomalyResolveMisses {
			st.Status = "resolved"
			st.ResolvedAt = now
			events = append(events, stateToEvent(st, "resolve", now))
		}
	}

	// 清理过期的已恢复状态。
	for fp, st := range t.states {
		if st.Status == "resolved" && !st.ResolvedAt.IsZero() && now.Sub(st.ResolvedAt) > anomalyStateTTL {
			delete(t.states, fp)
		}
	}
	for _, st := range t.states {
		if st.Status == "active" {
			activeCount++
		}
	}
	_ = t.save()
	return events, activeCount
}

func (t *Tracker) save() error {
	list := make([]*anomalyState, 0, len(t.states))
	for _, st := range t.states {
		list = append(list, st)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Fingerprint < list[j].Fingerprint })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(t.path), 0o755); err != nil {
		return err
	}
	tmp := t.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, t.path)
}

func stateToEvent(st *anomalyState, action string, now time.Time) model.AnomalyEvent {
	return model.AnomalyEvent{
		EventID:     fmt.Sprintf("%s-%s-%d", action, st.Fingerprint, now.UnixNano()),
		Fingerprint: st.Fingerprint,
		Action:      action,
		Rule:        st.Rule,
		Check:       st.Check,
		Severity:    st.Severity,
		Title:       st.Title,
		Target:      st.Target,
		Detail:      st.Detail,
		Advice:      st.Advice,
		MITRE:       st.MITRE,
		Chain:       st.Chain,
		FirstSeen:   st.FirstSeen,
		LastSeen:    st.LastSeen,
		Count:       st.Count,
	}
}

// collectCandidates 从本轮报告中提取异常候选（仅 critical/high 发现 + 行为事件），按指纹去重。
func collectCandidates(rep *model.AgentReport) map[string]*anomalyState {
	out := map[string]*anomalyState{}
	if rep == nil {
		return out
	}
	if rep.Report != nil {
		for _, f := range rep.Report.Findings {
			if f.Severity != model.Critical && f.Severity != model.High {
				continue
			}
			fp := fingerprintFinding(f)
			if _, ok := out[fp]; ok {
				continue
			}
			out[fp] = &anomalyState{
				Fingerprint: fp, Rule: f.ID, Check: f.Check, Severity: f.Severity,
				Title: f.Title, Target: f.Target, Detail: f.Evidence, Advice: f.Advice, MITRE: f.MITRE,
			}
		}
	}
	for _, ev := range rep.Events {
		if ev.Severity != model.Critical && ev.Severity != model.High {
			continue
		}
		fp := fingerprintBehavior(ev)
		if _, ok := out[fp]; ok {
			continue
		}
		out[fp] = &anomalyState{
			Fingerprint: fp, Rule: ev.Rule, Check: "behavior", Severity: ev.Severity,
			Title: ev.Title, Target: ev.Target, Detail: ev.Detail, Advice: ev.Advice, MITRE: ev.MITRE, Chain: ev.Chain,
		}
	}
	return out
}

var rePID = regexp.MustCompile(`pid=\d+`)

// normTarget 归一化目标（去掉 pid 等易变字段），保证同一问题指纹稳定。
func normTarget(s string) string {
	s = rePID.ReplaceAllString(s, "")
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func normCmdline(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

func fingerprintFinding(f model.Finding) string {
	return "f-" + shortHash("finding|"+f.Check+"|"+normTarget(f.Target)+"|"+strings.ToLower(f.Title))
}

func fingerprintBehavior(ev model.BehaviorEvent) string {
	parent, comm, exe, cmdline := "", "", "", ""
	if n := len(ev.Chain); n > 0 {
		last := ev.Chain[n-1]
		comm = strings.ToLower(last.Comm)
		exe = strings.TrimSuffix(strings.ToLower(last.Exe), " (deleted)")
		cmdline = normCmdline(last.Cmdline)
		if n >= 2 {
			parent = strings.ToLower(ev.Chain[n-2].Comm)
		}
	}
	return "b-" + shortHash("behavior|"+ev.Rule+"|"+parent+"|"+comm+"|"+exe+"|"+cmdline)
}

// ---------------- 本地每日备份 ----------------

// writeBaseline 把完整巡检快照保存为 <state-dir>/baseline/YYYY-MM-DD.json（每天一份），
// 只存本地不上传，并清理超过 keepDays 天的旧备份。
func writeBaseline(stateDir string, now time.Time, rep *model.AgentReport, keepDays int) (string, error) {
	if keepDays <= 0 {
		keepDays = 7
	}
	dir := filepath.Join(stateDir, "baseline")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	day := now.Format("2006-01-02")
	path := filepath.Join(dir, day+".json")
	if _, err := os.Stat(path); err != nil {
		data, err := json.Marshal(rep)
		if err != nil {
			return "", err
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return "", err
		}
		if err := os.Rename(tmp, path); err != nil {
			return "", err
		}
	}
	// 清理超过保留天数的旧备份。
	entries, _ := os.ReadDir(dir)
	cutoff := now.AddDate(0, 0, -keepDays)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || len(name) != len("2006-01-02.json") {
			continue
		}
		d, err := time.ParseInLocation("2006-01-02", strings.TrimSuffix(name, ".json"), time.Local)
		if err != nil {
			continue
		}
		if d.Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
	return path, nil
}

// ---------------- 心跳与异常上报 ----------------

func buildHeartbeat(rep *model.AgentReport, activeAnomalies int) *model.Heartbeat {
	hb := &model.Heartbeat{
		AgentID:         rep.AgentID,
		SentAt:          rep.SentAt,
		Hostname:        rep.System.Hostname,
		AgentVersion:    scan.Version,
		Tags:            rep.Tags,
		Runtime:         rep.Runtime,
		System:          rep.System,
		ActiveAnomalies: activeAnomalies,
		Trigger:         rep.Trigger,
	}
	if rep.Report != nil {
		hb.Score = rep.Report.Score
		hb.Grade = rep.Report.Grade
		hb.Summary = rep.Report.Summary
	}
	return hb
}

// postJSON 向服务端上报 JSON（>2KB 自动 gzip）。
func postJSON(ctx context.Context, opt Options, path string, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var payload io.Reader = bytes.NewReader(body)
	compressed := false
	if len(body) > 2048 {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, werr := zw.Write(body); werr == nil && zw.Close() == nil && buf.Len() < len(body) {
			payload = bytes.NewReader(buf.Bytes())
			compressed = true
		}
	}
	url := strings.TrimRight(opt.Server, "/") + path
	reqCtx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if compressed {
		req.Header.Set("Content-Encoding", "gzip")
	}
	req.Header.Set("User-Agent", "sentinel-agent/"+scan.Version)
	if opt.Token != "" {
		req.Header.Set("Authorization", "Bearer "+opt.Token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("服务端返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func pushHeartbeat(ctx context.Context, opt Options, hb *model.Heartbeat) error {
	return postJSON(ctx, opt, "/api/v1/agent/heartbeat", hb)
}

func pushAnomalies(ctx context.Context, opt Options, rep *model.AnomalyReport) error {
	return postJSON(ctx, opt, "/api/v1/agent/anomaly", rep)
}

// spoolAnomalies 异常上报失败时暂存本地，下周期补发。
func spoolAnomalies(dir string, rep *model.AnomalyReport) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	data, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("anomaly-%d.json", time.Now().UnixNano()))
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}
