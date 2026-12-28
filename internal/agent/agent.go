// Package agent 实现数据采集 Agent：周期执行巡检、组装主机画像并上报服务端。
package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
	"mtime.com/linux_Sentinel_Sec/internal/config"
	"mtime.com/linux_Sentinel_Sec/internal/containers"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
	"mtime.com/linux_Sentinel_Sec/internal/report"
	"mtime.com/linux_Sentinel_Sec/internal/scan"
	"mtime.com/linux_Sentinel_Sec/internal/sysinfo"
)

// Options Agent 启动参数。
type Options struct {
	Server     string
	Token      string
	AgentID    string
	Root       string
	Interval   time.Duration
	Once       bool
	StateDir   string
	SpoolDir   string
	ScanConfig string
	Tags       string
	Timeout    time.Duration
	Verbose    bool
	NoColor    bool
	Print      bool
	// NoDockerAPI 关闭 Docker Engine API 只读查询，仅用 /proc 发现容器。
	NoDockerAPI bool
	// NoContainerScan 关闭宿主机容器发现（仅巡检主机自身）。
	NoContainerScan bool
	// ProcWatch 开启进程树实时监控（默认 10s 快照差分，异常才上报）。
	ProcWatch bool
	// ProcWatchInterval 进程树快照间隔。
	ProcWatchInterval time.Duration
	// BaselineDays 本地每日完整备份保留天数（<state-dir>/baseline，0 表示不备份）。
	BaselineDays int
	// FullReport 额外把完整巡检报告上报到旧接口（调试用）。
	FullReport bool
}

// Execute 解析参数并运行 Agent。
func Execute(args []string) int {
	fs := flag.NewFlagSet("sentinel agent", flag.ContinueOnError)
	var opt Options
	fs.StringVar(&opt.Server, "server", envOr("SENTINEL_SERVER", "http://127.0.0.1:8080"), "服务端地址，如 http://10.0.0.5:8080")
	fs.StringVar(&opt.Token, "token", envOr("SENTINEL_TOKEN", ""), "上报鉴权 Token（服务端 --token 配置）")
	fs.StringVar(&opt.AgentID, "id", envOr("SENTINEL_AGENT_ID", ""), "Agent 唯一 ID，默认自动生成并持久化")
	fs.StringVar(&opt.Root, "root", "", "扫描根目录，默认 /（容器内即容器根文件系统；离线分析可指向采集包）")
	fs.DurationVar(&opt.Interval, "interval", 5*time.Minute, "采集上报周期")
	fs.BoolVar(&opt.Once, "once", false, "只采集上报一次后退出")
	fs.StringVar(&opt.StateDir, "state-dir", envOr("SENTINEL_STATE_DIR", "./sentinel-state"), "Agent 状态目录（保存 agent_id、失败暂存队列）")
	fs.StringVar(&opt.SpoolDir, "spool-dir", "", "上报失败时的本地暂存目录，默认 <state-dir>/spool")
	fs.StringVar(&opt.ScanConfig, "config", "config.yaml", "巡检项配置（recent_days 等）")
	fs.StringVar(&opt.Tags, "tags", envOr("SENTINEL_TAGS", ""), "Agent 标签，逗号分隔，如 role=tidb,env=prod")
	fs.DurationVar(&opt.Timeout, "timeout", 20*time.Second, "上报 HTTP 超时")
	fs.BoolVar(&opt.Verbose, "verbose", false, "本地同时打印完整巡检报告")
	fs.BoolVar(&opt.NoColor, "no-color", false, "本地报告关闭颜色")
	fs.BoolVar(&opt.Print, "print", true, "本地打印摘要")
	fs.BoolVar(&opt.NoDockerAPI, "no-docker-api", false, "关闭 Docker Engine API 只读查询（仅通过 /proc 发现容器）")
	fs.BoolVar(&opt.NoContainerScan, "no-container-scan", false, "关闭宿主机容器发现（只巡检主机自身）")
	fs.BoolVar(&opt.ProcWatch, "proc-watch", true, "开启进程树实时监控（周期快照差分 + 父子链规则，仅异常事件上报；--proc-watch=false 关闭）")
	fs.DurationVar(&opt.ProcWatchInterval, "proc-watch-interval", 10*time.Second, "进程树快照间隔（负载高时自动退避，最大 60s）")
	fs.IntVar(&opt.BaselineDays, "baseline-days", 7, "本地每日完整备份保留天数（state-dir/baseline，0 关闭）")
	fs.BoolVar(&opt.FullReport, "full-report", false, "同时上报完整巡检报告到旧接口（调试用；默认只上报心跳与异常事件）")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "sentinel agent —— Linux 主机安全巡检采集 Agent（支持虚机 / 容器 / 数据库服务器）\n\n用法:\n  sentinel agent [参数]\n\n参数:\n")
		fs.PrintDefaults()
		fmt.Fprintln(os.Stderr, "\n示例:\n  sentinel agent --server http://10.0.0.5:8080 --token secret --interval 5m\n  sentinel agent --once --root ./testdata/fixture-root --server http://127.0.0.1:8080")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if opt.SpoolDir == "" {
		opt.SpoolDir = filepath.Join(opt.StateDir, "spool")
	}
	if opt.Interval < 10*time.Second {
		opt.Interval = 10 * time.Second
	}
	if opt.ProcWatchInterval < 2*time.Second {
		opt.ProcWatchInterval = 2 * time.Second
	}

	scanCfg, err := config.Load(opt.ScanConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent] 加载巡检配置失败: %v\n", err)
		return 1
	}

	// Agent ID：参数 > 状态文件 > 生成并持久化。
	if err := os.MkdirAll(opt.StateDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "[agent] 创建状态目录失败: %v\n", err)
		return 1
	}
	agentID := strings.TrimSpace(opt.AgentID)
	if agentID == "" {
		agentID = loadAgentID(opt.StateDir)
	}
	if agentID == "" {
		host, _ := os.Hostname()
		agentID = sanitizeID(host) + "-" + randomHex(4)
	}
	_ = saveAgentID(opt.StateDir, agentID)

	root := fsutil.NewRoot(opt.Root)
	tags := splitCSV(opt.Tags)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Printf("[agent] id=%s server=%s root=%s interval=%s\n", agentID, opt.Server, displayRoot(root), opt.Interval)

	// 进程树实时监控：周期快照 + 差分 + 父子链规则，事件仅在命中异常时随下次上报发送。
	var eng *behavior.Engine
	if opt.ProcWatch && !opt.Once && root.IsLive() {
		eng = behavior.NewEngine()
		fmt.Printf("[agent] 进程树监控: 开启 interval=%s（单轮耗时超阈值自动退避）\n", opt.ProcWatchInterval)
		go watchProcs(ctx, root, eng, opt.ProcWatchInterval, opt.Verbose)
	}

	// 本地异常状态机：相同异常只上报一次；连续 3 轮消失后上报恢复；恢复后再现重新上报。
	tracker := NewTracker(opt.StateDir)

	trigger := "startup"
	for {
		// 先尝试补发历史失败上报（异常事件/全量报告）。
		if n := drainSpool(ctx, opt); n > 0 {
			fmt.Printf("[agent] 已补发历史暂存上报 %d 份\n", n)
		}
		rep := collectOnce(root, scanCfg, agentID, trigger, tags, opt.NoDockerAPI, opt.NoContainerScan, eng)
		if opt.Once {
			// 单次采集没有实时监控引擎：用当前进程树的静态父子链检查填充事件。
			rep.Events, rep.ProcCount = behavior.SnapshotEvents(root)
		}
		now := time.Now()

		// 1) 本地异常状态机：只产生新异常（open）与恢复（resolve）事件。
		events, activeCount := tracker.Observe(rep, now)

		// 2) 本地每日完整备份（不上传）。
		if opt.BaselineDays > 0 {
			if _, err := writeBaseline(opt.StateDir, now, rep, opt.BaselineDays); err != nil {
				fmt.Fprintf(os.Stderr, "[agent] 本地每日备份失败: %v\n", err)
			}
		}

		// 3) 心跳：更新在线状态与主机摘要（正常主机每周期只发这一条）。
		hb := buildHeartbeat(rep, activeCount)
		if err := pushHeartbeat(ctx, opt, hb); err != nil {
			fmt.Fprintf(os.Stderr, "[agent] 心跳上报失败: %v\n", err)
		}

		// 4) 异常事件：有新增/恢复才上报，相同异常不重复报。
		if len(events) > 0 {
			ar := &model.AnomalyReport{AgentID: agentID, SentAt: now, Events: events}
			if err := pushAnomalies(ctx, opt, ar); err != nil {
				path, serr := spoolAnomalies(opt.SpoolDir, ar)
				if serr != nil {
					fmt.Fprintf(os.Stderr, "[agent] 异常上报失败(%v)，暂存也失败: %v\n", err, serr)
				} else {
					fmt.Fprintf(os.Stderr, "[agent] 异常上报失败(%v)，已暂存到 %s，下个周期重试\n", err, path)
				}
			} else {
				opened, resolved := 0, 0
				for _, ev := range events {
					if ev.Action == "resolve" {
						resolved++
					} else {
						opened++
					}
				}
				fmt.Printf("[agent] 异常上报成功 open=%d resolve=%d 活动异常=%d\n", opened, resolved, activeCount)
			}
		}

		// 5) 调试模式：额外上报完整巡检报告到旧接口。
		if opt.FullReport {
			if err := pushReport(ctx, opt, rep); err != nil {
				path, serr := spoolReport(opt.SpoolDir, rep)
				if serr != nil {
					fmt.Fprintf(os.Stderr, "[agent] 全量报告上报失败(%v)，暂存也失败: %v\n", err, serr)
				} else {
					fmt.Fprintf(os.Stderr, "[agent] 全量报告上报失败(%v)，已暂存到 %s\n", err, path)
				}
			} else {
				fmt.Printf("[agent] 全量报告上报成功 report_id=%s score=%d total=%d\n",
					rep.ReportID, rep.Report.Score, rep.Report.Summary.Total)
			}
		}

		if opt.Verbose {
			report.RenderText(os.Stdout, rep.Report, !opt.NoColor, false)
		}
		if opt.Once {
			return 0
		}
		trigger = "schedule"
		select {
		case <-ctx.Done():
			fmt.Println("[agent] 收到退出信号，停止采集")
			return 0
		case <-time.After(opt.Interval):
		}
	}
}

func collectOnce(root *fsutil.Root, scanCfg *config.Config, agentID, trigger string, tags []string, noDockerAPI, noContainerScan bool, eng *behavior.Engine) *model.AgentReport {
	now := time.Now()
	rep := scan.Run(scan.Options{Root: root, Cfg: scanCfg, Now: now})
	sys := sysinfo.Collect(root, scan.Version)
	rt := sysinfo.DetectRuntime(root)
	sys.Roles = sysinfo.DetectRoles(root)
	var cs []model.ContainerInfo
	if !noContainerScan && rt.Type != "container" {
		// 宿主机（物理机/虚拟机）侧发现本机容器，容器内无需安装 Agent。
		cs = containers.Discover(root, containers.Options{DisableDockerAPI: noDockerAPI})
	}
	// 取走自上次上报以来捕获的行为异常事件（无事件时为空，不上报额外数据）。
	var events []model.BehaviorEvent
	procCount := 0
	if eng != nil {
		events = eng.Drain()
		procCount = eng.ProcCount()
	}
	reportID := fmt.Sprintf("%s-%s", agentID, now.Format("20060102-150405"))
	return &model.AgentReport{
		ReportID:   reportID,
		AgentID:    agentID,
		SentAt:     now,
		Trigger:    trigger,
		Runtime:    rt,
		System:     sys,
		Containers: cs,
		Events:     events,
		ProcCount:  procCount,
		Report:     rep,
		Tags:       tags,
	}
}

// watchProcs 周期执行进程树快照差分并应用行为规则。
// 自适应退避：单轮耗时 > 200ms 时把间隔翻倍（上限 60s），连续 3 轮 < 50ms 后逐步恢复，
// 保证安全监控自身不会在宿主机繁忙/进程数暴涨时成为负担。
func watchProcs(ctx context.Context, root *fsutil.Root, eng *behavior.Engine, base time.Duration, verbose bool) {
	if base < 2*time.Second {
		base = 2 * time.Second
	}
	interval := base
	fastRounds := 0
	for {
		t0 := time.Now()
		events := eng.Observe(root, t0)
		elapsed := time.Since(t0)
		if verbose {
			for _, ev := range events {
				fmt.Printf("[proc-watch] %s %s %s | %s\n", ev.Rule, ev.Severity, ev.Title, ev.Detail)
			}
		}
		switch {
		case elapsed > 200*time.Millisecond:
			fastRounds = 0
			interval *= 2
			if interval > 60*time.Second {
				interval = 60 * time.Second
			}
		case elapsed < 50*time.Millisecond:
			fastRounds++
			if fastRounds >= 3 && interval > base {
				interval /= 2
				if interval < base {
					interval = base
				}
				fastRounds = 0
			}
		default:
			fastRounds = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// pushReport 上报完整巡检报告（旧接口，仅 --full-report 调试模式使用）。
func pushReport(ctx context.Context, opt Options, rep *model.AgentReport) error {
	return postJSON(ctx, opt, "/api/v1/agent/report", rep)
}

// spoolReport 把报告暂存到本地队列。
func spoolReport(dir string, rep *model.AgentReport) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	data, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, rep.ReportID+".json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

// drainSpool 尝试补发暂存队列，返回成功条数。
func drainSpool(ctx context.Context, opt Options) int {
	entries, err := os.ReadDir(opt.SpoolDir)
	if err != nil {
		return 0
	}
	sent := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(opt.SpoolDir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if strings.HasPrefix(e.Name(), "anomaly-") {
			var ar model.AnomalyReport
			if err := json.Unmarshal(data, &ar); err != nil {
				continue
			}
			if err := pushAnomalies(ctx, opt, &ar); err != nil {
				break // 服务端仍不可用，下周期再试
			}
			_ = os.Remove(path)
			sent++
			continue
		}
		var rep model.AgentReport
		if err := json.Unmarshal(data, &rep); err != nil {
			continue
		}
		rep.Trigger = "retry"
		if err := pushReport(ctx, opt, &rep); err != nil {
			break // 服务端仍不可用，下周期再试
		}
		_ = os.Remove(path)
		sent++
	}
	return sent
}

func loadAgentID(stateDir string) string {
	b, err := os.ReadFile(filepath.Join(stateDir, "agent_id"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func saveAgentID(stateDir, id string) error {
	return os.WriteFile(filepath.Join(stateDir, "agent_id"), []byte(id+"\n"), 0o600)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "0000"
	}
	return hex.EncodeToString(b)
}

func sanitizeID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "agent"
	}
	return out
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func displayRoot(root *fsutil.Root) string {
	if root.IsLive() {
		return "/"
	}
	return root.Dir()
}

var errNoServer = errors.New("未配置服务端地址")
