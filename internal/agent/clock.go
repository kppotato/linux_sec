package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 事件时间可信度监控：把墙上时间、单调时钟、主机时间同步状态、时钟跳变与
// Audit 事件时间超前分开表达。不依赖外部命令（timedatectl/chronyc），只做有界文件读取。
// 边界：无法仅凭文件确认 chrony/ntpd 是否真正同步时，状态明确为 unknown，不推定 synced。

const (
	clockStateFileName     = "clock-state.json"
	clockJumpThreshold     = 5 * time.Second
	clockFutureEventWindow = 60 * time.Second
	clockAlertCooldown     = 10 * time.Minute
)

type clockSampleState struct {
	BootID       string    `json:"boot_id,omitempty"`
	WallUnixNano int64     `json:"wall_unix_nano"`
	UptimeSec    float64   `json:"uptime_sec"`
	ObservedAt   time.Time `json:"observed_at"`
	LastJumpAt   time.Time `json:"last_jump_at,omitempty"`
}

type clockMonitor struct {
	root     *fsutil.Root
	path     string
	interval time.Duration

	mu          sync.Mutex
	lastSample  time.Time
	lastAlertAt time.Time
	lastJumpAt  time.Time
	status      model.ClockStatus
}

func newClockMonitor(root *fsutil.Root, stateDir string, interval time.Duration) *clockMonitor {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &clockMonitor{
		root:     root,
		path:     filepath.Join(stateDir, clockStateFileName),
		interval: interval,
		status:   model.ClockStatus{State: "unknown", SyncSource: "unknown"},
	}
}

func (m *clockMonitor) Status() model.ClockStatus {
	if m == nil {
		return model.ClockStatus{State: "unavailable", Reason: "时钟监控未初始化"}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// Observe 采样当前时间可信度，并在检测到时钟跳变或 Audit 事件时间显著超前时产生 BEH-034 告警。
func (m *clockMonitor) Observe(now time.Time, lastAuditEvent time.Time) (model.ClockStatus, []model.BehaviorEvent) {
	if m == nil {
		return model.ClockStatus{State: "unavailable", Reason: "时钟监控未初始化"}, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	if !m.lastSample.IsZero() && now.Sub(m.lastSample) < m.interval {
		return m.status, nil
	}
	m.lastSample = now
	st := model.ClockStatus{
		State:        "unknown",
		SyncSource:   "unknown",
		WallTime:     now,
		LastSampleAt: now,
		LastJumpAt:   m.lastJumpAt,
	}
	uptime, err := readProcUptime(m.root)
	if err != nil {
		st.State = "unavailable"
		st.Reason = "无法读取单调时钟 /proc/uptime: " + shortErr(err)
		m.status = st
		return st, nil
	}
	st.MonotonicUptimeSec = uptime
	bootID, _ := m.root.ReadString("/proc/sys/kernel/random/boot_id")
	st.BootID = strings.TrimSpace(bootID)
	syncSource, syncState, syncReason := detectClockSync(m.root)
	st.SyncSource = syncSource
	if syncState == "synced" {
		st.State = "synced"
	} else if syncReason != "" {
		st.Reason = syncReason
	}

	prev, prevOK := m.loadState()
	var events []model.BehaviorEvent
	if prevOK && prev.BootID != "" && st.BootID != "" && prev.BootID == st.BootID && prev.WallUnixNano > 0 {
		wallDelta := now.Sub(time.Unix(0, prev.WallUnixNano))
		monoDelta := time.Duration((uptime - prev.UptimeSec) * float64(time.Second))
		skew := wallDelta - monoDelta
		st.WallDeltaMS = wallDelta.Milliseconds()
		st.MonotonicDeltaMS = monoDelta.Milliseconds()
		st.SkewMS = skew.Milliseconds()
		if math.Abs(skew.Seconds()) > clockJumpThreshold.Seconds() {
			st.JumpDetected = true
			st.LastJumpAt = now
			m.lastJumpAt = now
			st.State = "jump_detected"
			st.Reason = fmt.Sprintf("墙上时间增量与单调时钟增量偏差 %dms，超过 %s 阈值（可能人为改时或 NTP 跳变）",
				skew.Milliseconds(), clockJumpThreshold)
			if ev, ok := m.alertEvent("jump", st.BootID, now, st.Reason); ok {
				events = append(events, ev)
			}
		}
	}

	if !lastAuditEvent.IsZero() {
		lag := now.Sub(lastAuditEvent)
		st.AuditEventLagSec = int64(lag.Seconds())
		if lag < -clockFutureEventWindow {
			st.EventTimeFuture = true
			if st.State != "unavailable" {
				st.State = "future_event_time"
			}
			msg := fmt.Sprintf("Audit 事件时间比 Agent 本机时间超前 %d 秒，事件时间线不可信", int64(-lag.Seconds()))
			if st.Reason != "" {
				st.Reason += "；" + msg
			} else {
				st.Reason = msg
			}
			if ev, ok := m.alertEvent("future_event_time", st.BootID, now, msg); ok {
				events = append(events, ev)
			}
		}
	}

	if err := m.saveState(clockSampleState{
		BootID:       st.BootID,
		WallUnixNano: now.UnixNano(),
		UptimeSec:    uptime,
		ObservedAt:   now,
		LastJumpAt:   m.lastJumpAt,
	}); err != nil {
		if st.Reason != "" {
			st.Reason += "；"
		}
		st.Reason += "时钟状态持久化失败: " + shortErr(err)
	}
	m.status = st
	return st, events
}

func (m *clockMonitor) alertEvent(kind, bootID string, now time.Time, detail string) (model.BehaviorEvent, bool) {
	if !m.lastAlertAt.IsZero() && now.Sub(m.lastAlertAt) < clockAlertCooldown {
		return model.BehaviorEvent{}, false
	}
	m.lastAlertAt = now
	seed := sha256.Sum256([]byte(kind + "|" + bootID + "|" + now.Truncate(time.Minute).Format(time.RFC3339)))
	return model.BehaviorEvent{
		EventID:    "clk-" + hex.EncodeToString(seed[:])[:16],
		Time:       now,
		Rule:       "BEH-034",
		Kind:       "health",
		Severity:   model.Medium,
		Score:      45,
		Title:      "主机时钟异常/事件时间不可信",
		Target:     "clock",
		Detail:     detail,
		Advice:     "核对 NTP/chrony 同步状态与主机时间变更记录；时间跳变期间的事件时间线仅作参考，需结合服务端接收时间与 Audit 原始时间交叉验证",
		MITRE:      "T1070.006",
		Source:     "clock-monitor",
		TimeSource: "agent_monotonic",
		Evidence: []model.Evidence{
			{Kind: "clock_state", Value: kind},
			{Kind: "wall_time", Value: now.Format(time.RFC3339Nano)},
			{Kind: "sync_source", Value: m.status.SyncSource},
		},
	}, true
}

func readProcUptime(root *fsutil.Root) (float64, error) {
	if root == nil {
		return 0, fmt.Errorf("root 为空")
	}
	raw, err := root.ReadString("/proc/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return 0, fmt.Errorf("/proc/uptime 为空")
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("/proc/uptime 格式非法")
	}
	return v, nil
}

// detectClockSync 只根据可验证的正向标记判定 synced；仅检测到同步守护进程时报告 unknown，不推定已同步。
func detectClockSync(root *fsutil.Root) (source, state, reason string) {
	if root == nil {
		return "unknown", "unknown", "无法检测时间同步状态"
	}
	if root.Exists("/run/systemd/timesync/synchronized") {
		return "systemd-timesyncd", "synced", ""
	}
	for _, marker := range []struct {
		path   string
		source string
	}{
		{"/run/chrony/chronyd.pid", "chrony"},
		{"/var/run/chrony/chronyd.pid", "chrony"},
		{"/var/run/chronyd.pid", "chrony"},
		{"/run/ntpd.pid", "ntpd"},
		{"/var/run/ntpd.pid", "ntpd"},
	} {
		if root.Exists(marker.path) {
			return marker.source, "unknown", marker.source + " 进程存在，但无法仅凭文件确认时间同步状态"
		}
	}
	return "none", "unknown", "未发现可验证的时间同步标记（timesyncd synchronized/chrony/ntpd）"
}

func (m *clockMonitor) loadState() (clockSampleState, bool) {
	raw, err := os.ReadFile(m.path)
	if err != nil {
		return clockSampleState{}, false
	}
	var st clockSampleState
	if err := json.Unmarshal(raw, &st); err != nil {
		return clockSampleState{}, false
	}
	if !st.LastJumpAt.IsZero() {
		m.lastJumpAt = st.LastJumpAt
	}
	return st, true
}

func (m *clockMonitor) saveState(st clockSampleState) error {
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	fh, err := os.CreateTemp(dir, ".clock-state-*.tmp")
	if err != nil {
		return err
	}
	tmp := fh.Name()
	if err := fh.Chmod(0o600); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := fh.Write(raw); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := fh.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, m.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDirFn(dir)
}
