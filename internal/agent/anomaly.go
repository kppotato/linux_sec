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

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/model"
	"mtime.com/linux_Sentinel_Sec/internal/scan"
)

const (
	// anomalyResolveMisses 连续多少轮未再检出同一异常（发现项），视为已恢复。
	anomalyResolveMisses = 3
	// anomalyStateTTL 本地已恢复状态保留时长（超过后从本地状态表清理）。
	anomalyStateTTL = 30 * 24 * time.Hour
	// behaviorActiveTTL 行为事件在活动计数中的保留时长（事件是一次性的，不发送 resolve）。
	behaviorActiveTTL = 30 * time.Minute
	// behaviorDedupWindow 同一行为事件指纹的默认去重窗口（可在配置中覆盖）。
	behaviorDedupWindow = 5 * time.Minute
)

// anomalyState Agent 本地维护的异常状态（按指纹去重）。
// Kind: finding（静态发现项，走持续/恢复状态机） / behavior（一次性行为事件，不自动恢复）。
type anomalyState struct {
	Fingerprint string `json:"fingerprint"`
	// SourceEventID 最近一次触发该行为异常的原始事件 ID（用于 ACK WAL）。
	SourceEventID string              `json:"source_event_id,omitempty"`
	Kind          string              `json:"kind,omitempty"`
	Status        string              `json:"status"` // active / resolved
	Rule          string              `json:"rule"`
	Check         string              `json:"check,omitempty"`
	Severity      model.Severity      `json:"severity"`
	Score         int                 `json:"score,omitempty"`
	Title         string              `json:"title"`
	Target        string              `json:"target,omitempty"`
	Detail        string              `json:"detail,omitempty"`
	Advice        string              `json:"advice,omitempty"`
	MITRE         string              `json:"mitre,omitempty"`
	Chain         []model.ProcNode    `json:"chain,omitempty"`
	Container     *model.ContainerRef `json:"container,omitempty"`
	FirstSeen     time.Time           `json:"first_seen"`
	LastSeen      time.Time           `json:"last_seen"`
	LastReported  time.Time           `json:"last_reported,omitempty"`
	ResolvedAt    time.Time           `json:"resolved_at,omitempty"`
	Count         int                 `json:"count"`
	Misses        int                 `json:"misses,omitempty"`
}

// Tracker 本地异常状态机：发现项按指纹去重、连续 3 轮消失上报恢复；
// 行为事件为一次性事件：每次发生（去重窗口外）重新上报，不因进程退出自动恢复。
// 状态保存在 <state-dir>/anomalies.json。
type Tracker struct {
	path   string
	states map[string]*anomalyState
	// DedupWindow 行为事件去重窗口；<=0 时使用默认 5 分钟。
	DedupWindow time.Duration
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
// 规则：
//   - 发现项（finding）：新指纹 open 一次；仅在本轮采集完整（CollectStatus 未降级）时累计缺失，
//     连续 3 轮未再检出才 resolve；采集不完整时保持 active，不误恢复。
//   - 行为事件（behavior）：一次性事件，每次发生（超过去重窗口）都上报，不因进程退出自动 resolve；
//     同一指纹在去重窗口内重复只累计 Count 与证据。
func (t *Tracker) Observe(rep *model.AgentReport, now time.Time) (events []model.AnomalyEvent, activeCount int) {
	if now.IsZero() {
		now = time.Now()
	}
	complete := true
	if rep != nil && rep.CollectStatus != nil {
		complete = !rep.CollectStatus.DegradedNow()
	}
	dedupWindow := t.DedupWindow
	if dedupWindow <= 0 {
		dedupWindow = behaviorDedupWindow
	}

	// ---------- 1) 发现项（finding）状态机 ----------
	candidates := collectCandidates(rep)
	fps := make([]string, 0, len(candidates))
	for fp := range candidates {
		fps = append(fps, fp)
	}
	sort.Strings(fps)

	for _, fp := range fps {
		c := candidates[fp]
		c.Kind = "finding"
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
			st.Kind = "finding"
			st.Rule, st.Check, st.Severity, st.Title = c.Rule, c.Check, c.Severity, c.Title
			st.Target, st.Detail, st.Advice, st.MITRE, st.Chain = c.Target, c.Detail, c.Advice, c.MITRE, c.Chain
			events = append(events, stateToEvent(st, "open", now))
		default:
			// 活动异常仍存在：只更新本地状态，不重复上报。
			st.Kind = "finding"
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

	// 本轮未再出现的活动发现项：仅采集完整时累计缺失，连续 3 轮后标记恢复并上报 resolve。
	// 行为事件不参与自动恢复（见下方逻辑）。
	var missing []string
	for fp, st := range t.states {
		if st.Status != "active" || st.Kind == "behavior" {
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
		if !complete {
			continue // 采集不完整：保持原状态，不累计缺失、不误报恢复
		}
		st.Misses++
		if st.Misses >= anomalyResolveMisses {
			st.Status = "resolved"
			st.ResolvedAt = now
			events = append(events, stateToEvent(st, "resolve", now))
		}
	}

	// ---------- 2) 行为事件（behavior）：一次性语义 ----------
	if rep != nil {
		for _, ev := range rep.Events {
			if ev.Severity != model.Critical && ev.Severity != model.High {
				continue
			}
			fp := fingerprintBehavior(ev)
			st, ok := t.states[fp]
			if !ok {
				st = &anomalyState{
					Fingerprint: fp, SourceEventID: ev.EventID, Kind: "behavior", Status: "active",
					Rule: ev.Rule, Check: "behavior", Severity: ev.Severity, Score: ev.Score,
					Title: ev.Title, Target: ev.Target, Detail: ev.Detail, Advice: ev.Advice,
					MITRE: ev.MITRE, Chain: ev.Chain, Container: ev.Container,
					FirstSeen: now, LastSeen: now, LastReported: now, Count: 1,
				}
				t.states[fp] = st
				events = append(events, stateToEvent(st, "open", now))
				continue
			}
			// 已存在（含历史已恢复的旧状态）：更新证据并判断是否超过去重窗口。
			st.Kind = "behavior"
			st.SourceEventID = ev.EventID
			st.Status = "active"
			st.ResolvedAt = time.Time{}
			st.Rule, st.Check, st.Severity = ev.Rule, "behavior", ev.Severity
			st.Title, st.Target, st.Detail, st.Advice, st.MITRE = ev.Title, ev.Target, ev.Detail, ev.Advice, ev.MITRE
			if len(ev.Chain) > 0 {
				st.Chain = ev.Chain
			}
			if ev.Container != nil {
				st.Container = ev.Container
			}
			if ev.Score > 0 {
				st.Score = ev.Score
			}
			st.LastSeen = now
			st.Count++
			st.Misses = 0
			if st.LastReported.IsZero() || now.Sub(st.LastReported) >= dedupWindow {
				// 超过去重窗口再次发生：作为新的行为事件重新上报（EventID 不同）。
				st.LastReported = now
				events = append(events, stateToEvent(st, "open", now))
			}
		}
	}

	// 清理过期的已恢复状态（仅发现项）；行为事件状态保留用于重开判断，但不无限占内存。
	for fp, st := range t.states {
		if st.Kind == "behavior" {
			if now.Sub(st.LastSeen) > anomalyStateTTL {
				delete(t.states, fp)
			}
			continue
		}
		if st.Status == "resolved" && !st.ResolvedAt.IsZero() && now.Sub(st.ResolvedAt) > anomalyStateTTL {
			delete(t.states, fp)
		}
	}
	for _, st := range t.states {
		if st.Status != "active" {
			continue
		}
		if st.Kind == "behavior" && now.Sub(st.LastSeen) > behaviorActiveTTL {
			continue
		}
		activeCount++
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
	srcID := ""
	if action == "open" {
		srcID = st.SourceEventID
	}
	return model.AnomalyEvent{
		EventID:       fmt.Sprintf("%s-%s-%d", action, st.Fingerprint, now.UnixNano()),
		SourceEventID: srcID,
		Fingerprint:   st.Fingerprint,
		Action:        action,
		Rule:          st.Rule,
		Check:         st.Check,
		Kind:          st.Kind,
		Severity:      st.Severity,
		Score:         st.Score,
		Title:         st.Title,
		Target:        st.Target,
		Detail:        st.Detail,
		Advice:        st.Advice,
		MITRE:         st.MITRE,
		Chain:         st.Chain,
		Container:     st.Container,
		FirstSeen:     st.FirstSeen,
		LastSeen:      st.LastSeen,
		Count:         st.Count,
	}
}

// collectCandidates 从本轮报告中提取发现项候选（仅 critical/high 发现），按指纹去重。
// 行为事件由 Observe 单独按一次性事件语义处理，不走此状态机。
func collectCandidates(rep *model.AgentReport) map[string]*anomalyState {
	out := map[string]*anomalyState{}
	if rep == nil || rep.Report == nil {
		return out
	}
	for _, f := range rep.Report.Findings {
		if f.Severity != model.Critical && f.Severity != model.High {
			continue
		}
		fp := fingerprintFinding(f)
		if _, ok := out[fp]; ok {
			continue
		}
		out[fp] = &anomalyState{
			Fingerprint: fp, Kind: "finding", Rule: f.ID, Check: f.Check, Severity: f.Severity,
			Title: f.Title, Target: f.Target, Detail: f.Evidence, Advice: f.Advice, MITRE: f.MITRE,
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
	if comm == "" {
		comm = strings.ToLower(ev.Comm)
	}
	ck := behavior.ContainerKey(ev.Container)
	return "b-" + shortHash("behavior|"+ev.Rule+"|"+ev.Pattern+"|"+ck+"|"+parent+"|"+comm+"|"+exe+"|"+cmdline)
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
		AgentID:          rep.AgentID,
		SentAt:           rep.SentAt,
		Hostname:         rep.System.Hostname,
		AgentVersion:     scan.Version,
		Tags:             rep.Tags,
		Runtime:          rep.Runtime,
		System:           rep.System,
		ActiveAnomalies:  activeAnomalies,
		ActiveIncidents:  rep.ActiveIncidents,
		UnknownIncidents: rep.UnknownIncidents,
		CollectStatus:    rep.CollectStatus,
		Trigger:          rep.Trigger,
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
	_, err := postJSONResponse(ctx, opt, path, v)
	return err
}

func postJSONResponse(ctx context.Context, opt Options, path string, v any) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, err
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
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if compressed {
		req.Header.Set("Content-Encoding", "gzip")
	}
	req.Header.Set("User-Agent", "sentinel-agent/"+scan.Version)
	tok, err := resolveToken(opt)
	if err != nil {
		return nil, fmt.Errorf("读取 Agent 凭据失败: %w", err)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	client := opt.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if readErr != nil {
		return nil, fmt.Errorf("读取服务端响应失败: %w", readErr)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("服务端返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return respBody, nil
}

func pushHeartbeat(ctx context.Context, opt Options, hb *model.Heartbeat) error {
	return postJSON(ctx, opt, "/api/v1/agent/heartbeat", hb)
}

// pushHealthBeacon 通过独立轻量端点上报 Agent 自身安全状态：
// 使用独立 5s 超时客户端，不经过 WAL/Spool/异常/入侵链路，主上报失败时仍可尝试送达。
func pushHealthBeacon(ctx context.Context, opt Options, b *model.AgentHealthBeacon) error {
	bo := opt
	if opt.HTTPClient != nil {
		c := *opt.HTTPClient
		c.Timeout = 5 * time.Second
		bo.HTTPClient = &c
	} else {
		bo.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	return postJSON(ctx, bo, "/api/v1/agent/health", b)
}

func pushAnomalies(ctx context.Context, opt Options, rep *model.AnomalyReport) error {
	return postJSON(ctx, opt, "/api/v1/agent/anomaly", rep)
}

func pushIncidents(ctx context.Context, opt Options, rep *model.IncidentReport) error {
	respBody, err := postJSONResponse(ctx, opt, "/api/v1/agent/incident", rep)
	if err != nil {
		return err
	}
	var ack struct {
		Status string `json:"ack"`
	}
	if err := json.Unmarshal(respBody, &ack); err != nil {
		return fmt.Errorf("服务端未返回有效的事件持久化确认: %w", err)
	}
	if ack.Status != "durable" {
		return fmt.Errorf("服务端未确认事件已持久化: ack=%q", ack.Status)
	}
	return nil
}

// spoolIncidents 入侵节点上报失败时暂存本地，下周期补发。
// 使用确定性文件名（实例 ID + 批次序号）并校验内容摘要，避免 Pending Batch 与 Spool 重复暂存，
// 同实例同序号但内容不同时报完整性冲突。
func spoolIncidents(dir string, rep *model.IncidentReport) (string, error) {
	return spoolIncidentBatch(dir, rep)
}

// spoolAnomalies 异常上报失败时暂存本地，下周期补发。
func spoolAnomalies(dir string, rep *model.AnomalyReport) (string, error) {
	data, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	highRisk := false
	for _, ev := range rep.Events {
		if ev.Severity == model.Critical || ev.Severity == model.High {
			highRisk = true
			break
		}
	}
	return spoolWrite(dir, "anomaly-", data, highRisk, 0)
}
