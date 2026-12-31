package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func setupClockFixture(t *testing.T, uptime string, syncMarker bool) (*fsutil.Root, string) {
	t.Helper()
	dir := t.TempDir()
	root := fsutil.NewRoot(dir)
	write := func(p, content string) {
		full := root.Path(p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("/proc/uptime", uptime+" 0.00\n")
	write("/proc/sys/kernel/random/boot_id", "boot-abc\n")
	if syncMarker {
		write("/run/systemd/timesync/synchronized", "")
	}
	return root, filepath.Join(dir, "state")
}

func TestClockMonitorSyncStatesAndUnavailable(t *testing.T) {
	now := time.Now()
	root, stateDir := setupClockFixture(t, "1234.50", true)
	m := newClockMonitor(root, stateDir, 30*time.Second)
	st, evs := m.Observe(now, time.Time{})
	if len(evs) != 0 || st.State != "synced" || st.SyncSource != "systemd-timesyncd" {
		t.Fatalf("存在同步标记应报告 synced: %+v", st)
	}
	if st.MonotonicUptimeSec != 1234.5 || st.BootID != "boot-abc" {
		t.Fatalf("应记录单调时钟与 boot_id: %+v", st)
	}
	if st.SkewMS != 0 || st.JumpDetected {
		t.Fatalf("首次采样不应判定跳变: %+v", st)
	}

	// 仅存在 chrony pid 文件时无法确认同步状态，必须为 unknown 而非 synced。
	root2, stateDir2 := setupClockFixture(t, "100.0", false)
	if err := os.MkdirAll(root2.Path("/run/chrony"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root2.Path("/run/chrony/chronyd.pid"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m2 := newClockMonitor(root2, stateDir2, 30*time.Second)
	st2, _ := m2.Observe(now, time.Time{})
	if st2.State != "unknown" || st2.SyncSource != "chrony" || !strings.Contains(st2.Reason, "无法仅凭文件确认") {
		t.Fatalf("仅检测到 chrony 进程应报告 unknown: %+v", st2)
	}

	// /proc/uptime 缺失 → unavailable，不能假装时间可信。
	dir := t.TempDir()
	m3 := newClockMonitor(fsutil.NewRoot(dir), filepath.Join(dir, "state"), 30*time.Second)
	st3, _ := m3.Observe(now, time.Time{})
	if st3.State != "unavailable" || st3.Reason == "" {
		t.Fatalf("单调时钟不可读应报告 unavailable: %+v", st3)
	}
}

func TestClockMonitorDetectsWallJumpAndFutureAuditTime(t *testing.T) {
	now := time.Now()
	root, stateDir := setupClockFixture(t, "1000.0", true)
	m := newClockMonitor(root, stateDir, 30*time.Second)
	if _, evs := m.Observe(now, time.Time{}); len(evs) != 0 {
		t.Fatalf("首次采样不应告警: %+v", evs)
	}
	// 70 秒后单调时钟仅前进 0.5 秒 → 墙上时间跳变约 69.5 秒。
	if err := os.WriteFile(root.Path("/proc/uptime"), []byte("1000.5 0.00\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, evs := m.Observe(now.Add(70*time.Second), time.Time{})
	if !st.JumpDetected || st.State != "jump_detected" || st.SkewMS < 60000 {
		t.Fatalf("应检测到墙上时间跳变: %+v", st)
	}
	if len(evs) != 1 || evs[0].Rule != "BEH-034" || evs[0].Source != "clock-monitor" {
		t.Fatalf("时钟跳变应产生 BEH-034: %+v", evs)
	}
	// 冷却期内不重复告警。
	if _, evs2 := m.Observe(now.Add(100*time.Second), time.Time{}); len(evs2) != 0 {
		t.Fatalf("冷却期内不应重复告警: %+v", evs2)
	}

	// 独立监控验证 Audit 事件时间显著超前。
	root2, stateDir2 := setupClockFixture(t, "2000.0", true)
	m2 := newClockMonitor(root2, stateDir2, 30*time.Second)
	st2, evs := m2.Observe(now, now.Add(5*time.Minute))
	if !st2.EventTimeFuture || st2.State != "future_event_time" || st2.AuditEventLagSec >= 0 {
		t.Fatalf("Audit 事件时间超前应标记不可信: %+v", st2)
	}
	if len(evs) != 1 || evs[0].Rule != "BEH-034" {
		t.Fatalf("未来事件时间应产生 BEH-034: %+v", evs)
	}

	// 重启（boot_id 变化）不应误判为时钟跳变。
	root3, stateDir3 := setupClockFixture(t, "10.0", true)
	m3 := newClockMonitor(root3, stateDir3, 30*time.Second)
	_, _ = m3.Observe(now, time.Time{})
	if err := os.WriteFile(root3.Path("/proc/sys/kernel/random/boot_id"), []byte("boot-new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root3.Path("/proc/uptime"), []byte("11.0 0.00\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st3, _ := m3.Observe(now.Add(10*time.Hour), time.Time{})
	if st3.JumpDetected || st3.State == "jump_detected" {
		t.Fatalf("重启后 boot_id 变化不应误报时钟跳变: %+v", st3)
	}
}

func TestEvaluateCollectHealthClockDegrades(t *testing.T) {
	base := model.CollectStatus{
		ProcessSource: model.SourceStatus{State: "ok"},
		AuditSource:   model.SourceStatus{State: "ok"},
	}
	cs := base
	cs.Clock = &model.ClockStatus{State: "jump_detected", JumpDetected: true}
	health, reasons := EvaluateCollectHealth(&cs, nil, false, false)
	if health != model.HealthPartial || len(reasons) == 0 || !strings.Contains(strings.Join(reasons, ";"), "时钟检测到跳变") {
		t.Fatalf("时钟跳变应使采集健康降级并说明原因: health=%s reasons=%v", health, reasons)
	}
	cs2 := base
	cs2.Clock = &model.ClockStatus{State: "unavailable"}
	health2, _ := EvaluateCollectHealth(&cs2, nil, false, false)
	if health2 != model.HealthPartial {
		t.Fatalf("单调时钟不可读应降级: %s", health2)
	}
	// synced / unknown 不应单独导致降级。
	cs3 := base
	cs3.Clock = &model.ClockStatus{State: "unknown", SyncSource: "chrony"}
	health3, _ := EvaluateCollectHealth(&cs3, nil, false, false)
	if health3 != model.HealthHealthy {
		t.Fatalf("同步状态未知不应单独判降级: %s", health3)
	}
}
