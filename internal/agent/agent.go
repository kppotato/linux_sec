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
	"math"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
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
	// AuditLog auditd 日志路径（为空时使用 config.yaml 的 behavior.audit_log）。
	AuditLog string
	// AuditEnabled 是否启用 auditd 事件采集（无日志时自动降级）。
	AuditEnabled bool
	// AuditRulesFile 受控 Audit 规则清单路径。
	AuditRulesFile string
	// AuditHealthIntervalSec 有效规则/内核 Audit 状态核验周期（秒）。
	AuditHealthIntervalSec int
	// AuditProbeEnabled 是否启用受控端到端采集验证。
	AuditProbeEnabled bool
	// AuditProbeIntervalSec 受控端到端采集验证周期（秒）。
	AuditProbeIntervalSec int
	// SensitiveBaseline 敏感文件完整性基线参数（默认关闭，需显式审批初始化）。
	SensitiveBaselineEnabled     bool
	SensitiveBaselineIntervalSec int
	SensitiveBaselineFiles       string
	InitSensitiveBaseline        bool
	BaselineApprover             string
	// ConfigPubKey 配置签名校验公钥文件（Ed25519；配置后必须提供 <config>.sig 且 config_version 单调递增）。
	ConfigPubKey string
	// BinaryPubKey Agent 二进制发布签名公钥（Ed25519；配合 <binary>.sig 验证首次信任与升级）。
	BinaryPubKey string
	// BinaryTrustDigest 安装阶段提供的外部可信二进制 SHA-256（hex）。
	BinaryTrustDigest string
	// ApproveBinarySHA256 管理员显式审批当前二进制摘要（需与当前二进制一致，用于从未验证升级为可信）。
	ApproveBinarySHA256 string
	// ProcState 是否启用服务进程自身状态监测（maps/fd/status）。
	ProcState bool
	// Performance 是否启用资源预算与三态自适应降级。
	Performance bool
	// ProcStateInterval 深度状态检查独立间隔（<=0 表示跟随主循环 opt.Interval）。
	ProcStateInterval time.Duration
	// MapsInterval 服务进程 maps 深度检查独立周期（<=0 表示跟随 --proc-state-interval）。
	MapsInterval time.Duration
	// FDInterval 服务进程 FD/fdinfo 深度检查独立周期（<=0 表示跟随 --proc-state-interval）。
	FDInterval time.Duration
	// TLS 传输安全：服务端 HTTPS / mTLS 客户端参数。
	TLSCACert   string // --tls-ca：校验服务端证书的私有 CA（PEM）
	TLSCert     string // --tls-cert：客户端证书（mTLS）
	TLSKey      string // --tls-key：客户端私钥（mTLS）
	TLSInsecure bool   // --tls-insecure：跳过服务端证书校验（仅测试）
	// TokenFile 每周期从文件读取 Token（支持不重启轮换），优先于 --token。
	TokenFile string
	// HTTPClient 由 buildHTTPClient 构建；为空时使用默认客户端。
	HTTPClient *http.Client
}

// Execute 解析参数并运行 Agent。
func Execute(args []string) int {
	fs := flag.NewFlagSet("sentinel agent", flag.ContinueOnError)
	var opt Options
	fs.StringVar(&opt.Server, "server", envOr("SENTINEL_SERVER", "http://127.0.0.1:8080"), "服务端地址，如 http://10.0.0.5:8080")
	fs.StringVar(&opt.Token, "token", envOr("SENTINEL_TOKEN", ""), "仅本机开发/HTTP 使用；HTTPS 必须使用 0600 --token-file")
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
	fs.StringVar(&opt.AuditLog, "audit-log", envOr("SENTINEL_AUDIT_LOG", ""), "auditd 日志路径（默认取 config.yaml 的 behavior.audit_log，缺省 /var/log/audit/audit.log）")
	fs.BoolVar(&opt.AuditEnabled, "audit", true, "启用 auditd 事件采集（execve/文件/connect；日志不可用时自动降级）")
	fs.StringVar(&opt.AuditRulesFile, "audit-rules-file", "", "受控 Audit 规则清单路径（默认取 config.yaml 的 behavior.audit_rules_file）")
	fs.IntVar(&opt.AuditHealthIntervalSec, "audit-health-interval", 0, "有效规则与内核 Audit 状态核验周期（秒，默认 15）")
	fs.BoolVar(&opt.AuditProbeEnabled, "audit-probe", false, "启用受控端到端 Audit 采集验证（默认关闭；仅执行无害测试事件）")
	fs.IntVar(&opt.AuditProbeIntervalSec, "audit-probe-interval", 0, "受控端到端 Audit 采集验证周期（秒，默认 300）")
	fs.BoolVar(&opt.SensitiveBaselineEnabled, "sensitive-baseline", false, "启用敏感文件完整性基线核验（需先用 --init-sensitive-baseline 显式审批初始化）")
	fs.IntVar(&opt.SensitiveBaselineIntervalSec, "sensitive-baseline-interval", 0, "敏感文件基线核验周期（秒，默认 60）")
	fs.StringVar(&opt.SensitiveBaselineFiles, "sensitive-baseline-files", "", "敏感文件基线核验清单（逗号分隔；留空使用默认清单）")
	fs.BoolVar(&opt.InitSensitiveBaseline, "init-sensitive-baseline", false, "按当前主机状态显式审批初始化敏感文件基线后退出（需配合 --baseline-approver）")
	fs.StringVar(&opt.BaselineApprover, "baseline-approver", "", "敏感文件基线审批人（初始化必填；本地基线不等同于抗本机 root 篡改）")
	fs.StringVar(&opt.ConfigPubKey, "config-pubkey", "", "配置签名校验公钥文件（Ed25519；启用后必须提供 <config>.sig 且 config_version 单调递增，拒绝回滚与同版本篡改）")
	fs.StringVar(&opt.BinaryPubKey, "binary-pubkey", "", "Agent 二进制发布签名公钥（Ed25519；配合 <binary>.sig 验证首次信任与升级，拒绝降级/同版本替换）")
	fs.StringVar(&opt.BinaryTrustDigest, "binary-trust-digest", "", "安装阶段提供的 Agent 二进制可信 SHA-256（hex；首次运行或授权升级时与当前二进制比对）")
	fs.StringVar(&opt.ApproveBinarySHA256, "approve-binary-sha256", "", "管理员显式审批当前 Agent 二进制 SHA-256（必须与当前二进制一致，审批后建立可信基线）")
	fs.BoolVar(&opt.ProcState, "proc-state", true, "启用服务进程自身状态监测（maps/fd/status：异常模块、内存马、身份变化）")
	fs.BoolVar(&opt.Performance, "perf", true, "启用资源预算与三态自适应降级（normal/pressure/critical，压力下暂停非关键深检）")
	fs.DurationVar(&opt.ProcStateInterval, "proc-state-interval", 0, "服务进程深度状态检查间隔（默认跟随 -interval；可独立降频）")
	fs.DurationVar(&opt.MapsInterval, "maps-interval", 0, "服务进程 maps 深度检查独立周期（默认跟随 --proc-state-interval；可单独降频，如 10m）")
	fs.DurationVar(&opt.FDInterval, "fd-interval", 0, "服务进程 FD/fdinfo 深度检查独立周期（默认跟随 --proc-state-interval；可单独降频，如 30m）")
	fs.StringVar(&opt.TLSCACert, "tls-ca", envOr("SENTINEL_TLS_CA", ""), "校验服务端 HTTPS 证书的私有 CA 文件（PEM）")
	fs.StringVar(&opt.TLSCert, "tls-cert", envOr("SENTINEL_TLS_CERT", ""), "客户端证书文件（服务端开启 mTLS 时使用）")
	fs.StringVar(&opt.TLSKey, "tls-key", envOr("SENTINEL_TLS_KEY", ""), "客户端私钥文件（与 --tls-cert 成对）")
	fs.BoolVar(&opt.TLSInsecure, "tls-insecure", false, "跳过服务端 HTTPS 证书校验（仅测试用，不推荐生产）")
	fs.StringVar(&opt.TokenFile, "token-file", envOr("SENTINEL_TOKEN_FILE", ""), "从普通文件读取 Token（Unix 权限必须为 0600；每次请求重读；配置后读取失败不回退）")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "sentinel agent —— Linux 主机安全巡检采集 Agent（支持虚机 / 容器 / 数据库服务器）\n\n用法:\n  sentinel agent [参数]\n\n参数:\n")
		fs.PrintDefaults()
		fmt.Fprintln(os.Stderr, "\n示例:\n  sentinel agent --server https://10.0.0.5:8443 --token-file /etc/sentinel/agent.token --interval 5m\n  sentinel agent --server http://127.0.0.1:8080 --token <仅本机开发 Token>")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if err := validateAgentTokenSource(opt); err != nil {
		fmt.Fprintf(os.Stderr, "[agent] 凭据配置错误: %v\n", err)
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
	// TLS 客户端：校验参数并构建带证书/CA 的 HTTP 客户端（未配置 TLS 时为 nil）。
	httpClient, err := buildHTTPClient(opt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent] TLS 配置错误: %v\n", err)
		return 2
	}
	opt.HTTPClient = httpClient
	if opt.TLSInsecure {
		fmt.Fprintln(os.Stderr, "[agent] 警告: 已开启 --tls-insecure，跳过服务端证书校验，仅可用于测试")
	}
	if strings.HasPrefix(strings.ToLower(opt.Server), "http://") && (opt.TLSCACert != "" || opt.TLSCert != "" || opt.TLSInsecure) {
		fmt.Fprintln(os.Stderr, "[agent] 警告: 配置了 TLS 参数但 --server 是 http:// 地址，TLS 参数不会生效")
	}

	// 配置信任校验：同一份字节先验签（可选）再解析，并执行 config_version 防回滚。
	scanCfg, configTrust, err := config.LoadVerifiedConfig(opt.ScanConfig, opt.ConfigPubKey, opt.StateDir, time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent] 配置信任校验失败（拒绝启动）: %v\n", err)
		return 1
	}
	// 服务角色策略：默认只观察；仅命中精确、有期限且校验通过的例外才降级保留审计记录。
	servicePolicy := behavior.NewServicePolicy(scanCfg.ServiceRoles)

	// Agent ID：参数 > 状态文件 > 生成并持久化。
	if err := os.MkdirAll(opt.StateDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "[agent] 创建状态目录失败: %v\n", err)
		return 1
	}
	// 状态目录独占运行锁：同一 StateDir 只允许一个 Agent 进程，持有到进程退出。
	stateLock, lockErr := acquireStateDirLock(opt.StateDir)
	if lockErr != nil {
		fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] state_dir_locked: %v\n", lockErr)
		return 1
	}
	defer func() { _ = stateLock.Release() }()
	agentID := strings.TrimSpace(opt.AgentID)
	if agentID == "" {
		agentID = loadAgentID(opt.StateDir)
	}
	if agentID == "" {
		host, _ := os.Hostname()
		agentID = sanitizeID(host) + "-" + randomHex(4)
	}
	_ = saveAgentID(opt.StateDir, agentID)
	// 敏感文件基线初始化：必须显式提供审批人，且拒绝覆盖已有基线（避免抹掉偏离证据）。
	if opt.InitSensitiveBaseline {
		baseFiles := splitCSV(opt.SensitiveBaselineFiles)
		if len(baseFiles) == 0 {
			baseFiles = append([]string(nil), scanCfg.Behavior.SensitiveBaselineFiles...)
		}
		mon := newSensitiveBaselineMonitor(fsutil.NewRoot(opt.Root), opt.StateDir, agentID, baseFiles, 0, true)
		if err := mon.Init(opt.BaselineApprover, time.Now()); err != nil {
			fmt.Fprintf(os.Stderr, "[agent] 敏感文件基线初始化失败: %v\n", err)
			return 1
		}
		fmt.Printf("[agent] 敏感文件基线已初始化: %s（审批人 %s；%s）\n", mon.path, strings.TrimSpace(opt.BaselineApprover), sensitiveBaselineWarning)
		return 0
	}
	// Agent 上报实例 ID 与批次序号持久化在状态目录：重启后沿用同一实例与单调递增序号，
	// 使停机前 Spool 中未补发完的历史批次与重启后的新批次处于同一序号空间，
	// 避免新实例批次与旧 Spool 批次交错导致服务端反复切换序号空间。
	// 序号状态文件缺失时，若仍存在 Pending Batch 或 Spool 中历史入侵批次，
	// 不得自动生成新实例继续运行（旧批次可能尚未确认，会切换序号空间）；
	// 必须拒绝启动并进入人工完整性恢复流程。
	if _, statErr := os.Stat(incidentSeqPath(opt.StateDir)); errors.Is(statErr, os.ErrNotExist) {
		pendingExists, spoolIncidents, checkErr := detectHistoricalIncidentData(opt.StateDir, opt.SpoolDir)
		if checkErr != nil {
			fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] sequence_state_missing_check_failed: 检查历史待确认入侵批次失败，拒绝自动创建新实例: %v\n", checkErr)
			return 1
		}
		if pendingExists || spoolIncidents > 0 {
			fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] sequence_state_missing_with_pending_data: 序号状态文件缺失，但存在历史待确认入侵批次（pending=%v spool_incident_files=%d）；拒绝自动生成新实例继续运行，请人工核对后恢复 incident-seq.json 或备份/移除历史批次数据再启动\n",
				pendingExists, spoolIncidents)
			return 1
		}
	} else if statErr != nil {
		fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] sequence_state_stat_failed: 检查序号状态文件失败，拒绝启动: %v\n", statErr)
		return 1
	}
	agentInstanceID, incSeqStart, seqLoaded, seqInitErr := loadOrInitIncidentSeq(opt.StateDir)
	if seqInitErr != nil {
		fmt.Fprintf(os.Stderr, "[agent] 初始化上报序号状态失败（无法可靠持久化实例与批次序号，拒绝启动以避免序号复用）: %v\n", seqInitErr)
		return 1
	}
	// 最近一次入侵节点批次状态（健康上报用）：delivered/spooled/allocated/content_persist_failed/uncertain。
	batchState := ""
	var batchSeq uint64
	var batchLastErr string
	// Pending Batch 完整性锁定：损坏或实例冲突时锁定，禁止创建新批次、禁止覆盖原文件，
	// 仅人工核对修复/移除 pending 文件并重启后解除。
	batchLocked := false
	batchLockReason := ""
	// 启动恢复：若存在未完成的 pending batch 且其序号高于已持久化序号（崩溃窗口：pending 已落盘、
	// 序号文件尚未推进），先补持久化序号，避免后续复用同一序号；损坏/冲突文件保持原样并进入锁定状态。
	if pb, ok, perr := loadIncidentPendingBatch(opt.StateDir); perr != nil {
		batchLocked = true
		batchLockReason = perr.Error()
		batchState = incidentBatchStateUncertain
		batchLastErr = perr.Error()
		fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] incident_batch_locked: 启动时 pending batch 无法解析，进入批次完整性锁定状态（保留原文件，禁止创建新批次；请人工核对修复/移除 incident-pending-batch.json 并重启）: %v\n", perr)
	} else if ok && pb.InstanceID != agentInstanceID {
		batchLocked = true
		batchLockReason = "pending batch 实例与当前实例不一致"
		batchState = incidentBatchStateUncertain
		batchLastErr = batchLockReason
		fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] incident_batch_locked: %s（pending_instance=%s current_instance=%s），保留原文件并禁止创建新批次，请人工核对\n",
			batchLockReason, pb.InstanceID, agentInstanceID)
	} else if ok && pb.BatchSeq > incSeqStart {
		if serr := saveIncidentSeq(opt.StateDir, agentInstanceID, pb.BatchSeq); serr != nil {
			fmt.Fprintf(os.Stderr, "[agent] 恢复 pending batch 序号失败（拒绝启动以避免序号复用）: %v\n", serr)
			return 1
		}
		incSeqStart = pb.BatchSeq
	}
	seqInstanceReset := !seqLoaded

	root := fsutil.NewRoot(opt.Root)
	tags := splitCSV(opt.Tags)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Printf("[agent] id=%s instance=%s seq_resume=%d seq_loaded=%v server=%s root=%s interval=%s\n", agentID, agentInstanceID, incSeqStart, seqLoaded, opt.Server, displayRoot(root), opt.Interval)

	// 行为监测配置（v1.1）。
	if opt.AuditLog == "" {
		opt.AuditLog = scanCfg.Behavior.AuditLog
	}
	if opt.AuditRulesFile == "" {
		opt.AuditRulesFile = scanCfg.Behavior.AuditRulesFile
	}
	if opt.AuditHealthIntervalSec <= 0 {
		opt.AuditHealthIntervalSec = scanCfg.Behavior.AuditHealthIntervalSec
	}
	if opt.AuditProbeIntervalSec <= 0 {
		opt.AuditProbeIntervalSec = scanCfg.Behavior.AuditProbeIntervalSec
	}
	opt.AuditProbeEnabled = opt.AuditProbeEnabled || scanCfg.Behavior.AuditProbeEnabled
	opt.SensitiveBaselineEnabled = opt.SensitiveBaselineEnabled || scanCfg.Behavior.SensitiveBaselineEnabled
	if opt.SensitiveBaselineIntervalSec <= 0 {
		opt.SensitiveBaselineIntervalSec = scanCfg.Behavior.SensitiveBaselineIntervalSec
	}
	if len(splitCSV(opt.SensitiveBaselineFiles)) == 0 {
		opt.SensitiveBaselineFiles = strings.Join(scanCfg.Behavior.SensitiveBaselineFiles, ",")
	}
	if !scanCfg.Behavior.AuditEnabled {
		opt.AuditEnabled = false
	}
	if !scanCfg.Behavior.ProcStateEnabled {
		opt.ProcState = false
	}
	if !scanCfg.Performance.Enabled {
		opt.Performance = false
	}
	dedupWindow := time.Duration(scanCfg.Behavior.DedupWindowMin) * time.Minute
	quietAfter := time.Duration(scanCfg.Behavior.QuietAfterMin) * time.Minute
	incWindow := time.Duration(scanCfg.Behavior.IncidentWindowSec) * time.Second

	// 统一资源预算管理器：所有采集模块共享 CPU/RSS/队列/扫描耗时预算与三态降级。
	limits := DefaultResourceLimits()
	limits.NormalScanBudget = time.Duration(scanCfg.Performance.MaxProcScanMS) * time.Millisecond
	limits.PressureScanBudget = limits.NormalScanBudget / 3
	if limits.PressureScanBudget < 10*time.Millisecond {
		limits.PressureScanBudget = 10 * time.Millisecond
	}
	limits.PressureRSSBytes = int64(scanCfg.Performance.PressureRSSMB) << 20
	limits.CriticalRSSBytes = int64(scanCfg.Performance.CriticalRSSMB) << 20
	limits.MaxMemoryMB = scanCfg.Performance.MaxMemoryMB
	limits.MaxMemoryPercent = scanCfg.Performance.MaxMemoryPercent
	if scanCfg.Performance.MaxProcStateProcs > 0 {
		limits.NormalDeepProcs = scanCfg.Performance.MaxProcStateProcs
		limits.PressureDeepProcs = scanCfg.Performance.MaxProcStateProcs / 4
		if limits.PressureDeepProcs < 1 {
			limits.PressureDeepProcs = 1
		}
	}
	if scanCfg.Performance.MaxWorkers > 0 {
		limits.MaxWorkers = scanCfg.Performance.MaxWorkers
	}
	rm := NewResourceManager(root, limits, opt.Performance)
	// 统一后台任务调度与隔离预算跟随 ResourceManager 三态模式。
	defaultBackground.SetMode(rm.Mode())
	if opt.Performance {
		effPressure, effCritical, effMax := rm.EffectiveRSSLimits()
		fmt.Printf("[agent] 性能保护: 开启（扫描预算 %s，RSS 压力 %.0fMB / 严重 %.0fMB（配置 %dMB / %dMB），有效内存上限 %.0fMB（max_memory_mb=%d，max_memory_percent=%.1f%%），宿主机压力阈值 CPU %.0f%%/%.0f%% I/O等待 %.0f%%/%.0f%% 可用内存 %.0f%%/%.0f%%）\n",
			limits.NormalScanBudget, float64(effPressure)/(1<<20), float64(effCritical)/(1<<20),
			scanCfg.Performance.PressureRSSMB, scanCfg.Performance.CriticalRSSMB,
			float64(effMax)/(1<<20), limits.MaxMemoryMB, limits.MaxMemoryPercent,
			limits.PressureHostCPUPercent, limits.CriticalHostCPUPercent,
			limits.PressureHostIOWaitPercent, limits.CriticalHostIOWaitPercent,
			limits.PressureHostMemAvailPercent, limits.CriticalHostMemAvailPercent)
	}
	// 本地 spool 参数可由配置覆盖。
	if scanCfg.Performance.SpoolMaxBytes > 0 {
		DefaultSpoolMaxBytes = scanCfg.Performance.SpoolMaxBytes
	}
	if scanCfg.Performance.SpoolHighMaxBytes > 0 {
		DefaultSpoolHighMaxBytes = scanCfg.Performance.SpoolHighMaxBytes
	}
	if scanCfg.Performance.SpoolMaxFileBytes > 0 {
		DefaultSpoolMaxFileBytes = scanCfg.Performance.SpoolMaxFileBytes
	}
	if scanCfg.Performance.SpoolMaxAgeDays > 0 {
		DefaultSpoolMaxAge = time.Duration(scanCfg.Performance.SpoolMaxAgeDays) * 24 * time.Hour
	}
	auditCfg := behavior.AuditAssemblyConfig{
		MaxPending:      scanCfg.Performance.AuditMaxPending,
		MaxEmitted:      scanCfg.Performance.AuditMaxEmitted,
		PendingTTL:      time.Duration(scanCfg.Performance.AuditPendingTTL) * time.Second,
		MaxBytesPerPoll: scanCfg.Performance.AuditMaxBytesPerPoll,
	}.Normalized()
	procOpt := buildProcStateOptions(scanCfg, opt, limits)
	// 启动时打印进程深检相关配置的实际生效值，避免配置未生效却无从察觉。
	partIvText := func(d time.Duration) string {
		if d <= 0 {
			return "跟随深检周期(" + effectiveProcStateInterval(opt).String() + ")"
		}
		return d.String()
	}
	fmt.Printf("[agent] 进程深检生效配置: max_proc_scan=%d max_proc_state_procs=%d max_workers=%d max_proc_scan_ms=%d proc_state_interval=%s maps_interval=%s fd_interval=%s\n",
		procOpt.LightMaxProcs, procOpt.MaxProcs, limits.MaxWorkers, scanCfg.Performance.MaxProcScanMS,
		effectiveProcStateInterval(opt), partIvText(opt.MapsInterval), partIvText(opt.FDInterval))

	// 进程树实时监控：周期快照 + 差分 + 父子链规则，事件仅在命中异常时随下次上报发送。
	var eng *behavior.Engine
	if opt.ProcWatch && !opt.Once && root.IsLive() {
		eng = behavior.NewEngineWithHost(agentID)
		fmt.Printf("[agent] 进程树监控: 开启 interval=%s（单轮耗时/资源预算超阈值自动退避）\n", opt.ProcWatchInterval)
		go watchProcs(ctx, root, eng, opt.ProcWatchInterval, opt.Verbose, rm)
	}

	// Audit 健康核验：有效规则、内核状态、backlog/lost 与可选端到端正向验证。
	auditMon := newAuditHealthMonitor(root, opt.AuditRulesFile,
		time.Duration(opt.AuditHealthIntervalSec)*time.Second,
		time.Duration(opt.AuditProbeIntervalSec)*time.Second,
		opt.AuditProbeEnabled)
	// 敏感文件完整性基线：默认关闭，且必须已显式审批初始化，否则仅报告 uninitialized。
	sensitiveMon := newSensitiveBaselineMonitor(root, opt.StateDir, agentID,
		splitCSV(opt.SensitiveBaselineFiles),
		time.Duration(opt.SensitiveBaselineIntervalSec)*time.Second,
		opt.SensitiveBaselineEnabled)
	// 事件时间可信度：墙上/单调时钟、同步状态、跳变与 Audit 事件时间超前检测。
	clockMon := newClockMonitor(root, opt.StateDir, 30*time.Second)
	// Agent 自身安全自检：二进制/配置基线、重启、状态目录、上报阻断与模块降级。
	selfMon := newSelfMonitor(opt.StateDir, agentID, "", opt.ScanConfig, 0)
	if configTrust != nil {
		selfMon.SetConfigTrust(configTrust.Version, configTrust.SignatureState, configTrust.Digest)
	}
	// 二进制首次信任/升级校验：无外部信任只标记 unverified，不自动信任当前二进制。
	if err := selfMon.InitBinaryTrust(time.Now(), binaryTrustOptions{
		Version:       scan.Version,
		PubKeyPath:    opt.BinaryPubKey,
		TrustedDigest: opt.BinaryTrustDigest,
		ApproveSHA256: opt.ApproveBinarySHA256,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] Agent 二进制信任校验失败（拒绝启动）: %v\n", err)
		return 1
	}
	uploadTrack := &uploadTracker{}
	// auditd 事件源（可选）：execve / 文件操作 / connect；持久化游标 + 轮转处理 + 后台 1s 增量消费。
	var tailer *behavior.AuditTailer
	var pump *auditPump
	if opt.AuditEnabled && root.IsLive() {
		tailer = behavior.NewPersistentAuditTailerWithConfig(opt.AuditLog, filepath.Join(opt.StateDir, "audit-cursor.json"), auditCfg)
		if tailer.Available() {
			pump = newAuditPump(root, agentID, tailer)
			pump.rm = rm
			pump.wal = newEventWAL(filepath.Join(opt.StateDir, "wal"))
			if n := pump.Replay(); n > 0 {
				fmt.Printf("[agent] 从 WAL 恢复未确认高危事件 %d 条\n", n)
			}
			if !opt.Once {
				go pump.run(ctx)
			}
			fmt.Printf("[agent] auditd 事件采集: 开启 log=%s（高危事件 WAL 落盘后提交游标）\n", opt.AuditLog)
		} else {
			fmt.Printf("[agent] auditd 事件采集: 日志不可用(%s)，降级为 /proc 快照\n", opt.AuditLog)
		}
	}
	// 服务进程自身状态监测（maps/fd/status，按需/预算触发）。
	procWatcher := behavior.NewProcStateWatcherWithOptions(procOpt)
	lastProcStateAt := time.Time{}
	procStateInterval := effectiveProcStateInterval(opt)
	// 入侵节点聚合与状态机。
	hostname, _ := os.Hostname()
	incTracker := behavior.NewIncidentTracker(filepath.Join(opt.StateDir, "incidents.json"), agentID, hostname, behavior.IncidentOptions{
		Window:      incWindow,
		QuietAfter:  quietAfter,
		DedupWindow: dedupWindow,
	})

	// 本地异常状态机：发现项按指纹去重/恢复；行为事件一次性上报。
	tracker := NewTracker(opt.StateDir)
	tracker.DedupWindow = dedupWindow

	trigger := "startup"
	var lastDeepSkipped int64
	// Agent 侧上报批次序号（持久化且跨重启单调递增；与服务端 EventCommitSeq 无关）。
	incBatchSeq := incSeqStart
	// 序号持久化失败状态：失败时不得发送新批次（避免重启后复用同一序号），
	// 以 sequence_persistence_failed 上报健康状态，持久化恢复后才继续推进序号。
	seqPersistFailed := false
	var seqPersistFailedTotal int64
	var seqPersistLastErr string
	for {
		// 新一轮后台 I/O 预算：限制单轮目录扫描条目、哈希/读取字节与耗时。
		defaultBackground.BeginRound()
		// 先尝试补发历史失败上报（异常事件/全量报告/入侵节点），单轮限量避免积压恢复冲击。
		if n, acked := drainSpoolWithAck(ctx, opt, scanCfg.Performance.MaxSpoolPerRound); n > 0 {
			fmt.Printf("[agent] 已补发历史暂存上报 %d 份\n", n)
			// 高危事件在 WAL 中保留到 spool 补发成功（服务端确认）后才 ACK，避免"WAL 已删、spool 又淘汰"导致无副本。
			if len(acked) > 0 {
				pump.AckReported(acked)
			}
		}
		rep := collectOnce(root, scanCfg, agentID, trigger, tags, opt.NoDockerAPI, opt.NoContainerScan, eng)
		if opt.Once {
			// 单次采集没有实时监控引擎：用当前进程树的静态父子链检查填充事件。
			rep.Events, rep.ProcCount = behavior.SnapshotEvents(root)
		}
		now := time.Now()

		// 0) 采集健康状态 + auditd 事件（后台队列）+ 服务进程自身状态（统一并入本轮行为事件）。
		status := buildCollectStatus(root, tailer, opt, now)
		if status.Audit == nil {
			status.Audit = &model.AuditHealth{
				State:        auditStateFromSource(status.AuditSource.State),
				Reason:       status.AuditSource.Reason,
				Architecture: runtime.GOARCH,
			}
		}
		if pump != nil {
			if opt.Once {
				pump.pollOnce()
			}
			rep.Events = append(rep.Events, pump.Drain()...)
			status.LostEvents += pump.LostBytes()
			ah := auditMon.Observe(now, tailer, pump, status.LostEvents)
			status.Audit = &ah
			evs, ok, reason := pump.Status()
			srcState, srcReason := auditSourceState(ah)
			if !ok {
				srcState = "unavailable"
				appendAuditReason(&srcReason, reason)
			} else if reason != "" {
				if srcState == "ok" {
					srcState = "partial"
				}
				appendAuditReason(&srcReason, reason)
			}
			status.AuditSource = model.SourceStatus{State: srcState, Events: evs, LastEvent: ah.LastEventAt, Reason: srcReason}
			status.FileSource = model.SourceStatus{State: srcState, Events: evs, LastEvent: ah.LastEventAt, Reason: srcReason}
			status.NetworkSource = model.SourceStatus{State: srcState, Events: evs, LastEvent: ah.LastEventAt, Reason: srcReason}
			// audit 事件完整率：超时未完整 / 缓存淘汰事件不得当作完整事件，单独统计上报。
			if as := tailer.AssemblyStats(); as.ExpiredPending > 0 || as.EvictedPending > 0 {
				status.AuditIncompleteEvents = as.ExpiredPending
				status.AuditEvictedEvents = as.EvictedPending
				if total := evs + as.ExpiredPending + as.EvictedPending; total > 0 {
					status.AuditCompleteRatio = float64(evs) / float64(total)
				}
			} else {
				status.AuditCompleteRatio = 1
			}
		} else if opt.AuditEnabled && root.IsLive() {
			ah := auditMon.Observe(now, tailer, pump, status.LostEvents)
			status.Audit = &ah
			srcState, srcReason := auditSourceState(ah)
			status.AuditSource = model.SourceStatus{State: srcState, Reason: srcReason}
			status.FileSource = model.SourceStatus{State: srcState, Reason: srcReason}
			status.NetworkSource = model.SourceStatus{State: srcState, Reason: srcReason}
		}
		if opt.ProcState && root.IsLive() && defaultBackground.Allow(bgTaskDeepScan) && now.Sub(lastProcStateAt) >= procStateInterval {
			lastProcStateAt = now
			procWatcher.SetMaxProcs(rm.DeepMaxProcs())
			procWatcher.SetMaxWorkers(rm.MaxWorkers())
			mapsIv, fdIv := effectivePartIntervals(opt, rm.Mode(), procStateInterval)
			procWatcher.SetPartIntervals(mapsIv, fdIv)
			rep.Events = append(rep.Events, procWatcher.ObserveWithBudget(
				root, agentID, now, rm.ScanBudget(), rm.AllowDeepScan())...)
		}
		// 敏感文件完整性基线核验：偏离事件并入本轮行为事件（有界读取，受独立周期控制）。
		baseEvents, baseStatus := sensitiveMon.Observe(now)
		if len(baseEvents) > 0 {
			rep.Events = append(rep.Events, baseEvents...)
			fmt.Printf("[agent][INTEGRITY] 敏感文件完整性基线偏离: %v\n", baseStatus.Mismatches)
		}
		// 事件时间可信度：区分墙上/单调时钟与 Audit 事件时间，跳变或事件时间超前时告警。
		var lastAuditEvent time.Time
		if status.Audit != nil {
			lastAuditEvent = status.Audit.LastEventAt
		}
		clockStatus, clockEvents := clockMon.Observe(now, lastAuditEvent)
		if len(clockEvents) > 0 {
			rep.Events = append(rep.Events, clockEvents...)
			fmt.Printf("[agent][CLOCK] %s\n", clockStatus.Reason)
		}
		if opt.AuditEnabled {
			clockStatus.EventTimeSource = "audit_ts+agent_wall"
		} else {
			clockStatus.EventTimeSource = "agent_wall"
		}
		status.Clock = &clockStatus
		// 服务角色短期例外：命中仅降级保留审计记录，绝不删除事件或自动加白。
		servicePolicy.Apply(rep.Events, now)
		srChanged, srOldVer, srOldDigest, srErr := observeServiceRoleConfig(opt.StateDir, scanCfg.ServiceRolesVersion, scanCfg.ServiceRolesDigest, now)
		if srErr != nil {
			fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] 服务角色策略状态记录失败: %v\n", srErr)
		} else if srChanged {
			rep.Events = append(rep.Events, serviceRoleConfigChangeEvent(agentID, scanCfg.ServiceRolesVersion, scanCfg.ServiceRolesDigest, srOldVer, srOldDigest, now))
			fmt.Printf("[agent][INTEGRITY] 服务角色策略配置变更: %s(%s) -> %s(%s)\n",
				srOldVer, shortDigest(srOldDigest), scanCfg.ServiceRolesVersion, shortDigest(scanCfg.ServiceRolesDigest))
		}
		srActive, srExpired := servicePolicy.Status(now)
		srStatus := &model.ServiceRoleStatus{
			Version:           scanCfg.ServiceRolesVersion,
			Digest:            scanCfg.ServiceRolesDigest,
			Roles:             len(scanCfg.ServiceRoles),
			ActiveExceptions:  srActive,
			ExpiredExceptions: srExpired,
			Mode:              "observe_only",
		}
		// 采集自身性能指标并更新三态模式（带滞回）。
		scanDur, scanCount, scanTruncated := eng.ScanStats()
		queueLen, queueCap, queueDropped, _ := pump.QueueStats()
		// 内核 audit_lost 由 ResourceManager 从 /proc/sys/kernel/audit_lost 读取，
		// 不再把 audit 日志轮转缺口字节计入内核丢失事件；二者分别上报。
		deepSkipped := procWatcher.Skipped()
		procRes := procWatcher.ScanResult()
		rel := pump.ReliabilityStats()
		deepCov := 0.0
		if procRes.ServiceTotal > 0 {
			deepCov = float64(procRes.Scanned) / float64(procRes.ServiceTotal)
			if deepCov > 1 {
				deepCov = 1
			}
		}
		coverage := &model.ProcCoverage{
			TotalProcesses:   procRes.Total,
			ServiceProcesses: procRes.ServiceTotal,
			DeepScanned:      procRes.Scanned,
			Skipped:          procRes.Skipped,
			Failed:           procRes.Failed,
			Truncated:        procRes.Truncated,
			Partial:          procRes.Partial,
			Complete:         procRes.Complete,
			SnapshotComplete: procRes.SnapshotComplete,
			DeepScanComplete: procRes.DeepScanComplete,
			DeepCoverage:     deepCov,
			MapsScanned:      procRes.MapsScanned,
			FDScanned:        procRes.FDScanned,
			MapsDeferred:     procRes.MapsDeferred,
			FDDeferred:       procRes.FDDeferred,
			Workers:          procRes.Workers,
			MaxUncheckedSec:  int64(procRes.MaxUnchecked / time.Second),
			Scope:            "服务进程 maps/fd/fdinfo 深度检查覆盖率（不代表整体安全覆盖率）",
		}
		for _, r := range procRes.FailReasons {
			if len(coverage.FailReasons) < 10 {
				coverage.FailReasons = append(coverage.FailReasons, r)
			}
		}
		bgDeferred, bgTimeouts, bgReadBytes, bgDurMS := defaultBackground.Stats()
		bgInFlight, bgMaxTaskMS, bgCrossGen := defaultBackground.IOStats()
		// 周期触发冷却表过期项清理并统计容量/有效冷却/近期淘汰（不常驻额外 goroutine）。
		cdCapacity, cdActive, cdRecent5M, cdLastAt := QuarantineCooldownStats()
		perf := rm.SampleWithProfile(now, queueLen, queueCap, queueDropped, 0, 0,
			scanDur, scanCount, deepSkipped, SampleProfile{
				QuarantineCooldownFS:           cdActive,
				QuarantineCooldownEvictions:    QuarantineCooldownEvictions(),
				QuarantineCooldownCapacity:     cdCapacity,
				QuarantineCooldownActive:       cdActive,
				QuarantineCooldownRecent5M:     cdRecent5M,
				QuarantineCooldownLastEviction: cdLastAt,
				BackgroundDeferredTasks:        bgDeferred,
				BackgroundTimeoutTasks:         bgTimeouts,
				BackgroundInFlightTasks:        bgInFlight,
				BackgroundMaxTaskDurationMS:    bgMaxTaskMS,
				BackgroundCrossGenerationTasks: bgCrossGen,
				BackgroundReadBytes:            bgReadBytes,
				BackgroundDurationMS:           bgDurMS,
				Coverage:                       coverage,
				MaxScanMS:                      scanDur.Milliseconds(),
				WALPending:                     rel.WALPending,
				WALMaxPending:                  rel.WALMaxPending,
				WALBytes:                       rel.WALBytes,
				WALOldestWaitSec:               rel.WALOldestWaitSec,
				WALFailed:                      rel.HighPersistFailed,
				WALWriteFailed:                 rel.WALWriteFailed,
				WALReadFailed:                  rel.WALReadFailed,
				WALCorrupted:                   rel.WALCorrupted,
				WALQuarantined:                 rel.WALQuarantined,
				WALQuarantineFailed:            rel.WALQuarantineFailed,
				WALIndexFailed:                 rel.WALIndexFailed,
				WALSyncFailed:                  rel.WALSyncFailed,
				WALRetry:                       rel.WALRetry,
				WALCapacityPct:                 rel.WALCapacityPercent,
				WALNearFull:                    rel.WALNearFull,
				HighEnqueued:                   rel.HighEnqueued,
				HighPersisted:                  rel.HighPersisted,
				HighReported:                   rel.HighReported,
				HighAcked:                      rel.HighAcked,
				HighLost:                       rel.HighLost,
				LowLost:                        rel.LowLost,
				AuditLogGapBytes:               status.LostEvents,
			})
		if status.Audit != nil {
			perf.AuditLostDelta = status.Audit.LostDelta
		}
		// 采样后同步最新资源模式到统一后台调度器（下一轮生效：CRITICAL 暂停非关键任务）。
		defaultBackground.SetMode(rm.Mode())
		status.Perf = perf
		var auditHealthView model.AuditHealth
		if status.Audit != nil {
			auditHealthView = *status.Audit
		}
		status.Coverage = buildModuleCoverage(now, root, opt, status, auditHealthView, procRes, baseStatus)
		status.AgentHealth = buildAgentHealth(now, opt, tailer, pump, procRes, rm, incidentSeqStatus{
			InstanceID:         agentInstanceID,
			LastSeq:            incBatchSeq,
			PersistFailed:      seqPersistFailed,
			PersistFailedTotal: seqPersistFailedTotal,
			LastError:          seqPersistLastErr,
			InstanceReset:      seqInstanceReset,
			BatchState:         batchState,
			BatchSeq:           batchSeq,
			BatchLastError:     batchLastErr,
			BatchLocked:        batchLocked,
			BatchLockReason:    batchLockReason,
		}, &baseStatus)
		status.AgentHealth.ServiceRoles = srStatus
		// Agent 自身安全自检：在采集健康评估前生成自身状态，并随独立健康通道上报。
		selfStatus, selfEvents := selfMon.Observe(now, agentInstanceID, uploadTrack.Snapshot(), degradedModuleNames(status))
		if len(selfEvents) > 0 {
			rep.Events = append(rep.Events, selfEvents...)
			fmt.Printf("[agent][SELF] %s\n", selfStatus.Reason)
		}
		status.AgentHealth.Self = &selfStatus
		deepSkippedThisRound := procRes.Truncated || procRes.Partial || deepSkipped > lastDeepSkipped
		EvaluateCollectHealth(&status, perf, scanTruncated, deepSkippedThisRound)
		// 独立轻量健康通道：主上报失败时仍尽量把 Agent 自身状态送达服务端（不进入 WAL/Spool）。
		if err := pushHealthBeacon(ctx, opt, &model.AgentHealthBeacon{
			AgentID:           agentID,
			SentAt:            now,
			Self:              &selfStatus,
			CollectHealth:     status.Health,
			CollectConfidence: status.Confidence,
			HealthReasons:     status.HealthReasons,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "[agent][SELF] 独立健康通道上报失败: %v\n", err)
		}
		lastDeepSkipped = deepSkipped
		rep.CollectStatus = &status
		complete := !status.DegradedNow()

		// 1) 入侵节点聚合与状态机（行为事件 → 入侵节点，含状态推进）。
		// Feed 会把本轮新增/变化的节点记入持久化 pending，下面与上次未确认的节点一起上报。
		incTracker.Feed(rep.Events, now, complete)
		rep.ActiveIncidents, rep.UnknownIncidents = incTracker.Stats()
		status.IncidentOverflow = incTracker.Overflow()
		if status.IncidentOverflow > 0 {
			fmt.Fprintf(os.Stderr, "[agent] 警告: 未关闭入侵节点超出本地上限 %d 个，未删除任何活动证据，请尽快处置或扩容\n", status.IncidentOverflow)
		}

		// 2) 本地异常状态机：发现项 open/resolve；行为事件一次性上报。
		events, activeCount := tracker.Observe(rep, now)

		// 3) 本地每日完整备份（不上传）。
		if opt.BaselineDays > 0 {
			if _, err := writeBaseline(opt.StateDir, now, rep, opt.BaselineDays); err != nil {
				fmt.Fprintf(os.Stderr, "[agent] 本地每日备份失败: %v\n", err)
			}
		}

		// 4) 心跳：更新在线状态与主机摘要（正常主机每周期只发这一条）。
		hb := buildHeartbeat(rep, activeCount)
		if err := pushHeartbeat(ctx, opt, hb); err != nil {
			uploadTrack.RecordFailure(now, err)
			fmt.Fprintf(os.Stderr, "[agent] 心跳上报失败: %v\n", err)
		} else {
			uploadTrack.RecordSuccess(now)
		}

		// 5) 异常事件：有新增/恢复才上报，相同异常不重复报。
		if len(events) > 0 {
			ar := &model.AnomalyReport{AgentID: agentID, SentAt: now, Events: events}
			if err := pushAnomalies(ctx, opt, ar); err != nil {
				uploadTrack.RecordFailure(now, err)
				path, serr := spoolAnomalies(opt.SpoolDir, ar)
				if serr != nil {
					fmt.Fprintf(os.Stderr, "[agent] 异常上报失败(%v)，暂存也失败: %v；保留 WAL 下轮重试\n", err, serr)
					// 上报与本地暂存都失败：保留 WAL 并释放内存去重，下轮从 WAL 重新取出，不丢发送机会。
					pump.ReleaseHigh(highEventIDs(rep.Events))
				} else {
					// 暂存成功只代表进入 spool；WAL 保留到 spool 补发成功（服务端确认）后再 ACK，避免交接期间丢副本。
					fmt.Fprintf(os.Stderr, "[agent] 异常上报失败(%v)，已暂存到 %s，下个周期重试\n", err, path)
				}
			} else {
				uploadTrack.RecordSuccess(now)
				opened, resolved := 0, 0
				for _, ev := range events {
					if ev.Action == "resolve" {
						resolved++
					} else {
						opened++
					}
				}
				fmt.Printf("[agent] 异常上报成功 open=%d resolve=%d 活动异常=%d\n", opened, resolved, activeCount)
				pump.AckReported(highEventIDs(rep.Events))
			}
		}

		// 6) 入侵节点：Pending Batch 优先恢复（序号与报告内容绑定的持久化单元），
		// 否则为本轮新增/变化 + 上次未确认节点分配新序号：先落盘 pending batch，再持久化序号，最后发送/入 spool。
		// 只有服务端 durable ACK 或可靠写入本地 spool 才 ACK 清除节点 pending。
		incNodes := incTracker.PendingNodes()
		if batchLocked {
			// 批次完整性锁定：禁止创建新批次、禁止覆盖/移动原始 pending 文件；
			// 仅人工核对修复或移除 pending 文件并重启后解除。
			batchState = incidentBatchStateUncertain
			if batchLastErr == "" {
				batchLastErr = batchLockReason
			}
		} else {
			pb, hasPending, pbErr := loadIncidentPendingBatch(opt.StateDir)
			if pbErr != nil {
				batchLocked = true
				batchLockReason = pbErr.Error()
				batchState = incidentBatchStateUncertain
				batchLastErr = pbErr.Error()
				fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] incident_batch_locked: pending batch 读取失败，进入批次完整性锁定状态（保留原文件不覆盖，禁止创建新批次；请人工核对修复/移除 incident-pending-batch.json 并重启）: %v\n", pbErr)
				pb, hasPending = nil, false
			} else if hasPending && pb.InstanceID != agentInstanceID {
				batchLocked = true
				batchLockReason = "pending batch 实例与当前实例不一致"
				batchState = incidentBatchStateUncertain
				batchLastErr = batchLockReason
				fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] incident_batch_locked: %s（pending_instance=%s current_instance=%s），保留原文件并禁止创建新批次，请人工核对\n",
					batchLockReason, pb.InstanceID, agentInstanceID)
				pb, hasPending = nil, false
			}
			if !batchLocked && hasPending {
				batchSeq = pb.BatchSeq
				if pb.BatchSeq > incBatchSeq {
					// 崩溃窗口：pending batch 已落盘但序号文件尚未推进，先补持久化序号再发送。
					if serr := saveIncidentSeq(opt.StateDir, agentInstanceID, pb.BatchSeq); serr != nil {
						seqPersistFailed = true
						seqPersistFailedTotal++
						seqPersistLastErr = serr.Error()
						batchState = incidentBatchStateAllocated
						batchLastErr = serr.Error()
						fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] sequence_persistence_failed: 恢复 pending batch 序号失败 instance=%s batch_seq=%d err=%v\n", agentInstanceID, pb.BatchSeq, serr)
					} else {
						if seqPersistFailed {
							fmt.Printf("[agent][INTEGRITY] 上报批次序号持久化已恢复，恢复正常序号上报 instance=%s seq=%d\n", agentInstanceID, pb.BatchSeq)
						}
						seqPersistFailed = false
						seqPersistLastErr = ""
						incBatchSeq = pb.BatchSeq
					}
				}
				if !seqPersistFailed {
					state, pushErr, spoolErr, spoolPath := sendOrSpoolIncidentBatch(ctx, opt, pb)
					if errors.Is(spoolErr, ErrIncidentBatchConflict) {
						batchLocked = true
						batchLockReason = spoolErr.Error()
						batchState = incidentBatchStateUncertain
						batchLastErr = spoolErr.Error()
						fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] incident_batch_conflict: 同实例同序号但 Spool 内容不同，进入批次完整性锁定状态（保留 pending 与 spool 原文件，禁止创建新批次，请人工核对）: %v\n", spoolErr)
						pump.ReleaseHigh(highSignalIDs(pb.Report.Nodes))
					} else {
						switch state {
						case incidentBatchStateDelivered:
							batchState = incidentBatchStateDelivered
							batchLastErr = ""
							if derr := deleteIncidentPendingBatch(opt.StateDir); derr != nil {
								fmt.Fprintf(os.Stderr, "[agent] pending batch 清理失败(下轮将幂等重发): %v\n", derr)
							}
							fmt.Printf("[agent] 恢复 pending batch 上报成功 seq=%d nodes=%d\n", pb.BatchSeq, len(pb.Report.Nodes))
							incTracker.Ack(incidentIDs(pb.Report.Nodes))
							pump.AckReported(highSignalIDs(pb.Report.Nodes))
						case incidentBatchStateSpooled:
							batchState = incidentBatchStateSpooled
							batchLastErr = ""
							if derr := deleteIncidentPendingBatch(opt.StateDir); derr != nil {
								fmt.Fprintf(os.Stderr, "[agent] pending batch 清理失败(下轮将幂等重发): %v\n", derr)
							}
							fmt.Fprintf(os.Stderr, "[agent] 恢复 pending batch 上报失败(%v)，已暂存到 %s，下个周期重试\n", pushErr, spoolPath)
							incTracker.Ack(incidentIDs(pb.Report.Nodes))
						default:
							batchState = incidentBatchStateAllocated
							batchLastErr = fmt.Sprintf("push=%v spool=%v", pushErr, spoolErr)
							fmt.Fprintf(os.Stderr, "[agent] 恢复 pending batch 上报失败(%v)，暂存也失败(%v)，保留 pending batch seq=%d 下轮重试\n", pushErr, spoolErr, pb.BatchSeq)
							pump.ReleaseHigh(highSignalIDs(pb.Report.Nodes))
						}
						if state == incidentBatchStateDelivered {
							uploadTrack.RecordSuccess(now)
						} else if pushErr != nil {
							uploadTrack.RecordFailure(now, pushErr)
						}
					}
				}
			} else if !batchLocked && len(incNodes) > 0 {
				if incBatchSeq == math.MaxUint64 {
					seqPersistFailed = true
					seqPersistFailedTotal++
					seqPersistLastErr = "上报批次序号已达上限"
					batchState = incidentBatchStateContentPersistFailed
					batchLastErr = seqPersistLastErr
					fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] sequence_persistence_failed: %s instance=%s last_seq=%d\n", seqPersistLastErr, agentInstanceID, incBatchSeq)
				} else {
					nextSeq := incBatchSeq + 1
					ir := &model.IncidentReport{
						AgentID:         agentID,
						SentAt:          now,
						Nodes:           incNodes,
						AgentInstanceID: agentInstanceID,
						BatchSeq:        nextSeq,
					}
					pending := &incidentPendingBatch{
						InstanceID: agentInstanceID,
						BatchSeq:   nextSeq,
						State:      incidentBatchStateAllocated,
						Report:     ir,
						CreatedAt:  now,
						UpdatedAt:  now,
					}
					if perr := saveIncidentPendingBatch(opt.StateDir, pending); perr != nil {
						// 已分配序号但未能持久化报告内容：不推进序号、不发送，保留 pending 节点下轮重试。
						batchState = incidentBatchStateContentPersistFailed
						batchSeq = nextSeq
						batchLastErr = perr.Error()
						fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] incident_batch_content_persist_failed: 序号与报告内容未能持久化，暂停发送 batch_seq=%d err=%v\n", nextSeq, perr)
					} else if serr := saveIncidentSeq(opt.StateDir, agentInstanceID, nextSeq); serr != nil {
						// 序号持久化失败：pending batch 已保留（内容与序号绑定），不发送、不推进内存序号；
						// 恢复后从 pending batch 继续，避免重启后复用同一序号。
						seqPersistFailed = true
						seqPersistFailedTotal++
						seqPersistLastErr = serr.Error()
						batchState = incidentBatchStateAllocated
						batchSeq = nextSeq
						batchLastErr = serr.Error()
						fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] sequence_persistence_failed: 上报批次序号持久化失败，暂停新批次上报 instance=%s last_seq=%d err=%v\n",
							agentInstanceID, incBatchSeq, serr)
					} else {
						if seqPersistFailed {
							fmt.Printf("[agent][INTEGRITY] 上报批次序号持久化已恢复，恢复正常序号上报 instance=%s seq=%d\n", agentInstanceID, nextSeq)
						}
						seqPersistFailed = false
						seqPersistLastErr = ""
						incBatchSeq = nextSeq
						batchSeq = nextSeq
						state, pushErr, spoolErr, spoolPath := sendOrSpoolIncidentBatch(ctx, opt, pending)
						if errors.Is(spoolErr, ErrIncidentBatchConflict) {
							batchLocked = true
							batchLockReason = spoolErr.Error()
							batchState = incidentBatchStateUncertain
							batchLastErr = spoolErr.Error()
							fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] incident_batch_conflict: 同实例同序号但 Spool 内容不同，进入批次完整性锁定状态（保留 pending 与 spool 原文件，禁止创建新批次，请人工核对）: %v\n", spoolErr)
							pump.ReleaseHigh(highSignalIDs(incNodes))
						} else {
							switch state {
							case incidentBatchStateDelivered:
								batchState = incidentBatchStateDelivered
								batchLastErr = ""
								if derr := deleteIncidentPendingBatch(opt.StateDir); derr != nil {
									fmt.Fprintf(os.Stderr, "[agent] pending batch 清理失败(下轮将幂等重发): %v\n", derr)
								}
								fmt.Printf("[agent] 入侵节点上报成功 nodes=%d 活动入侵=%d 未知=%d\n", len(incNodes), rep.ActiveIncidents, rep.UnknownIncidents)
								incTracker.Ack(incidentIDs(incNodes))
								pump.AckReported(highSignalIDs(incNodes))
							case incidentBatchStateSpooled:
								batchState = incidentBatchStateSpooled
								batchLastErr = ""
								if derr := deleteIncidentPendingBatch(opt.StateDir); derr != nil {
									fmt.Fprintf(os.Stderr, "[agent] pending batch 清理失败(下轮将幂等重发): %v\n", derr)
								}
								fmt.Fprintf(os.Stderr, "[agent] 入侵节点上报失败(%v)，已暂存到 %s，下个周期重试\n", pushErr, spoolPath)
								incTracker.Ack(incidentIDs(incNodes))
							default:
								batchState = incidentBatchStateAllocated
								batchLastErr = fmt.Sprintf("push=%v spool=%v", pushErr, spoolErr)
								fmt.Fprintf(os.Stderr, "[agent] 入侵节点上报失败(%v)，暂存也失败(%v)，保留 pending batch seq=%d 下轮重试\n", pushErr, spoolErr, nextSeq)
								pump.ReleaseHigh(highSignalIDs(incNodes))
							}
							if state == incidentBatchStateDelivered {
								uploadTrack.RecordSuccess(now)
							} else if pushErr != nil {
								uploadTrack.RecordFailure(now, pushErr)
							}
						}
					}
				}
			}
		}
		// 序号/批次持久化失败或状态不确定：立即补发一次健康状态（--once 模式没有下一轮机会）。
		if seqPersistFailed || batchLocked || batchState == incidentBatchStateContentPersistFailed || batchState == incidentBatchStateUncertain {
			status.AgentHealth = buildAgentHealth(now, opt, tailer, pump, procRes, rm, incidentSeqStatus{
				InstanceID:         agentInstanceID,
				LastSeq:            incBatchSeq,
				PersistFailed:      seqPersistFailed,
				PersistFailedTotal: seqPersistFailedTotal,
				LastError:          seqPersistLastErr,
				InstanceReset:      seqInstanceReset,
				BatchState:         batchState,
				BatchSeq:           batchSeq,
				BatchLastError:     batchLastErr,
			}, &baseStatus)
			status.AgentHealth.ServiceRoles = srStatus
			EvaluateCollectHealth(&status, perf, scanTruncated, deepSkippedThisRound)
			rep.CollectStatus = &status
			hb.CollectStatus = &status
			if herr := pushHeartbeat(ctx, opt, hb); herr != nil {
				fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] 完整性失败健康状态补报失败: %v\n", herr)
			}
		}

		// 7) 调试模式：额外上报完整巡检报告到旧接口。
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
			if seqPersistFailed || batchLocked || batchState == incidentBatchStateContentPersistFailed || batchState == incidentBatchStateUncertain {
				fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] 单次运行完整性失败: seq_persist_failed=%v batch_state=%s err=%s\n",
					seqPersistFailed, batchState, firstNonEmpty(seqPersistLastErr, batchLastErr))
				return 2
			}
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

// effectiveProcStateInterval 计算服务进程状态监测的实际调用周期：
// 以 --proc-state-interval（缺省跟随 -interval）为基准，若 maps/fd 独立周期更短，
// 则按最短周期调用，保证独立周期能够被及时执行；maps/fd 各自是否到期由 ProcStateWatcher 按进程判断。
func effectiveProcStateInterval(opt Options) time.Duration {
	d := opt.ProcStateInterval
	if d <= 0 {
		d = opt.Interval
	}
	if opt.MapsInterval > 0 && opt.MapsInterval < d {
		d = opt.MapsInterval
	}
	if opt.FDInterval > 0 && opt.FDInterval < d {
		d = opt.FDInterval
	}
	return d
}

// buildProcStateOptions 将配置映射到服务进程深检参数：
// max_proc_scan 控制每轮轻量枚举的 PID 数量（LightMaxProcs），
// max_proc_state_procs 控制每轮深检数量，max_workers 控制并发，max_proc_scan_ms 由 ScanBudget 控制时间预算。
func buildProcStateOptions(scanCfg *config.Config, opt Options, limits ResourceLimits) behavior.ProcStateOptions {
	procOpt := behavior.DefaultProcStateOptions()
	if scanCfg == nil {
		return procOpt
	}
	if scanCfg.Performance.MaxProcScan > 0 {
		procOpt.LightMaxProcs = scanCfg.Performance.MaxProcScan
	}
	if scanCfg.Performance.MaxProcStateProcs > 0 {
		procOpt.MaxProcs = scanCfg.Performance.MaxProcStateProcs
	}
	if scanCfg.Performance.MaxProcMapsBytes > 0 {
		procOpt.MaxMapsBytes = scanCfg.Performance.MaxProcMapsBytes
	}
	if scanCfg.Performance.MaxProcFDs > 0 {
		procOpt.MaxFDs = scanCfg.Performance.MaxProcFDs
	}
	// maps 与 FD/fdinfo 各自独立周期（<=0 表示每轮深检都读取，兼容旧行为）。
	procOpt.MapsInterval = opt.MapsInterval
	procOpt.FDInterval = opt.FDInterval
	// 并发深检 worker 上限（资源模式变化时每轮由 rm.MaxWorkers() 动态调整）。
	procOpt.MaxWorkers = limits.MaxWorkers
	return procOpt
}

// effectivePartIntervals 按资源模式调整 maps/FD 独立周期：
// pressure 下周期翻倍（降低深检频率），critical 进一步降低（实际已暂停深检）；
// normal 保持配置值（<=0 表示每轮深检都读取）。
func effectivePartIntervals(opt Options, mode MonitorMode, base time.Duration) (maps, fd time.Duration) {
	maps, fd = opt.MapsInterval, opt.FDInterval
	if mode == ModeNormal {
		return maps, fd
	}
	scale := func(d time.Duration) time.Duration {
		if d <= 0 {
			d = base
		}
		if mode == ModeCritical {
			return d * 4
		}
		return d * 2
	}
	return scale(maps), scale(fd)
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
// 双重自适应：① 单轮耗时 > 200ms 时把间隔翻倍（上限 60s），连续 3 轮 < 50ms 后逐步恢复；
// ② 遵循 ResourceManager 的模式与扫描预算，PRESSURE/CRITICAL 下自动降频并缩短单轮预算。
func watchProcs(ctx context.Context, root *fsutil.Root, eng *behavior.Engine, base time.Duration, verbose bool, rm *ResourceManager) {
	if base < 2*time.Second {
		base = 2 * time.Second
	}
	interval := base
	fastRounds := 0
	for {
		t0 := time.Now()
		events := eng.ObserveWithBudget(root, t0, rm.ScanBudget())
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
		effective := interval
		if rm != nil {
			switch rm.Mode() {
			case ModePressure:
				effective *= 2
			case ModeCritical:
				effective *= 4
			}
			if effective > 60*time.Second {
				effective = 60 * time.Second
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(effective):
		}
	}
}

// pushReport 上报完整巡检报告（旧接口，仅 --full-report 调试模式使用）。
func pushReport(ctx context.Context, opt Options, rep *model.AgentReport) error {
	return postJSON(ctx, opt, "/api/v1/agent/report", rep)
}

// spoolReport 把报告暂存到本地队列。
func spoolReport(dir string, rep *model.AgentReport) (string, error) {
	data, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	// 完整报告属于低优先级普通事件，受 spool 总量/单文件/保留期上限保护。
	return spoolWrite(dir, "", data, false, 0)
}

// drainSpool 尝试补发暂存队列，返回成功条数；maxFiles<=0 时不限制（兼容旧调用）。
func drainSpool(ctx context.Context, opt Options, maxFiles int) int {
	sent, _ := drainSpoolWithAck(ctx, opt, maxFiles)
	return sent
}

// drainSpoolWithAck 补发暂存队列，并返回已成功送达的高危事件 ID（用于 ACK WAL）。
// 高危 spool（incident- / 含 Critical/High 的 anomaly-）优先补发；单个文件成功后通过 spoolDelete 增量更新容量索引。
func drainSpoolWithAck(ctx context.Context, opt Options, maxFiles int) (int, []string) {
	entries, err := os.ReadDir(opt.SpoolDir)
	if err != nil {
		return 0, nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		names = append(names, e.Name())
	}
	rank := func(n string) int {
		switch {
		case strings.HasPrefix(n, "incident-"):
			return 0
		case strings.HasPrefix(n, "anomaly-"):
			return 1
		default:
			return 2
		}
	}
	sort.Slice(names, func(i, j int) bool {
		ri, rj := rank(names[i]), rank(names[j])
		if ri != rj {
			return ri < rj
		}
		return names[i] < names[j]
	})
	sent := 0
	deleted := 0
	var acked []string
	// 损坏/超大文件的隔离同样受单轮数量与哈希预算约束，预算耗尽时文件留待下轮处理。
	qBudget := newQuarantineBudget(spoolQuarantinePerRound, spoolQuarantineHashBudgetPerRound)
	for _, name := range names {
		if maxFiles > 0 && sent >= maxFiles {
			break
		}
		path := filepath.Join(opt.SpoolDir, name)
		if spoolFileOversized(path) {
			// 超过单文件上限的异常文件：不读取内容，直接隔离（受单轮隔离预算约束）。
			if spoolQuarantineBudget(opt.SpoolDir, path, "spool 文件超过单文件上限（oversized）", qBudget) {
				continue
			}
			// 隔离预算已用尽：保留文件待下轮处理，继续处理后续正常报告。
			continue
		}
		_, data, ok := spoolRead(path)
		if !ok {
			// payload_hash 校验失败 / 文件损坏：移入 quarantine 保留证据，不直接删除也不无限重试。
			if spoolQuarantineBudget(opt.SpoolDir, path, "spool 校验失败（JSON 损坏或 payload_hash 不匹配）", qBudget) {
				continue
			}
			// 隔离预算已用尽：保留文件待下轮处理。
			continue
		}
		if strings.HasPrefix(name, "anomaly-") {
			var ar model.AnomalyReport
			if err := json.Unmarshal(data, &ar); err != nil {
				// 文件校验通过但结构不兼容/损坏：隔离并记录原因，避免永久积压反复解析。
				// 同样受本轮隔离数量/哈希预算约束，预算耗尽时保留文件待下轮处理。
				spoolQuarantineBudget(opt.SpoolDir, path, "JSON 解析失败（报告结构不兼容或损坏）: "+err.Error(), qBudget)
				continue
			}
			if err := pushAnomalies(ctx, opt, &ar); err != nil {
				break // 服务端仍不可用，下周期再试
			}
			for _, ev := range ar.Events {
				if ev.SourceEventID != "" && (ev.Severity == model.Critical || ev.Severity == model.High) {
					acked = append(acked, ev.SourceEventID)
				}
			}
			if spoolDelete(opt.SpoolDir, path) {
				deleted++
			}
			sent++
			continue
		}
		if strings.HasPrefix(name, "incident-") {
			var ir model.IncidentReport
			if err := json.Unmarshal(data, &ir); err != nil {
				spoolQuarantineBudget(opt.SpoolDir, path, "JSON 解析失败（入侵节点报告结构不兼容或损坏）: "+err.Error(), qBudget)
				continue
			}
			if err := pushIncidents(ctx, opt, &ir); err != nil {
				break
			}
			acked = append(acked, highSignalIDs(ir.Nodes)...)
			if spoolDelete(opt.SpoolDir, path) {
				deleted++
			}
			sent++
			continue
		}
		var rep model.AgentReport
		if err := json.Unmarshal(data, &rep); err != nil {
			spoolQuarantineBudget(opt.SpoolDir, path, "JSON 解析失败（完整报告结构不兼容或损坏）: "+err.Error(), qBudget)
			continue
		}
		rep.Trigger = "retry"
		if err := pushReport(ctx, opt, &rep); err != nil {
			break // 服务端仍不可用，下周期再试
		}
		if spoolDelete(opt.SpoolDir, path) {
			deleted++
		}
		sent++
	}
	if deleted > 0 {
		// 批量删除后统一 fsync spool 目录一次；失败计入指标（重启后可能重复上报，服务端需幂等）。
		syncSpoolDir(opt.SpoolDir)
	}
	return sent, acked
}

// buildAgentHealth 汇总 Agent 自身采集能力健康状态（随心跳上报）：
// 不只报告发现了多少异常，还要报告是否仍有能力发现异常。
// incidentSeqStatus 上报批次序号运行状态，用于心跳/健康上报。
type incidentSeqStatus struct {
	InstanceID         string
	LastSeq            uint64
	PersistFailed      bool
	PersistFailedTotal int64
	LastError          string
	InstanceReset      bool
	BatchState         string
	BatchSeq           uint64
	BatchLastError     string
	BatchLocked        bool
	BatchLockReason    string
}

func buildAgentHealth(now time.Time, opt Options, tailer *behavior.AuditTailer, pump *auditPump, procRes behavior.ProcScanResult, rm *ResourceManager, seq incidentSeqStatus, sensitiveBase *model.SensitiveBaselineStatus) *model.AgentHealth {
	ah := &model.AgentHealth{
		LastProcSnapshotAt:       procRes.LastSnapshotAt,
		LastProcSnapshotComplete: procRes.LastSnapshotComplete,
		LastMapsCheckAt:          procRes.LastMapsCheck,
		LastFDCheckAt:            procRes.LastFDCheck,
		IncidentSeqInstanceID:    seq.InstanceID,
		IncidentSeqLast:          seq.LastSeq,
		IncidentSeqState:         "ok",
		IncidentSeqPersistFailed: seq.PersistFailedTotal,
		IncidentSeqLastError:     seq.LastError,
		IncidentSeqInstanceReset: seq.InstanceReset,
		IncidentBatchState:       seq.BatchState,
		IncidentBatchSeq:         seq.BatchSeq,
		IncidentBatchLastError:   seq.BatchLastError,
		IncidentBatchLocked:      seq.BatchLocked,
		IncidentBatchLockReason:  seq.BatchLockReason,
		SensitiveBaseline:        sensitiveBase,
	}
	if seq.PersistFailed {
		ah.IncidentSeqState = "sequence_persistence_failed"
	}
	if tailer != nil {
		ah.AuditCursorOffset = tailer.CommittedOffset()
	}
	var walCleanupUncertain bool
	var walCleanupFailAt, walCleanupSuccAt time.Time
	if pump != nil {
		ah.AuditLastReadAt = pump.LastReadAt()
		rel := pump.ReliabilityStats()
		ah.WALPending = rel.WALPending
		ah.WALOldestWaitSec = rel.WALOldestWaitSec
		ah.WALQuarantined = rel.WALQuarantined
		ah.WALQuarantineFailed = rel.WALQuarantineFailed
		ah.WALMissing = rel.WALMissing
		ah.WALOversized = rel.WALOversized
		walCleanupUncertain = rel.WALCleanupUncertain
		walCleanupFailAt = rel.WALCleanupFailedAt
		walCleanupSuccAt = rel.WALCleanupSuccessAt
		if rel.WALIndexFailed > 0 {
			ah.WALIndexError = "WAL 索引初始化失败 " + itoa64(rel.WALIndexFailed) + " 次"
		}
		if pump.wal != nil {
			ah.WALLastWriteAt = pump.wal.LastWriteAt()
		}
	}
	st := spoolSnapshot(opt.SpoolDir)
	ah.SpoolPending = st.Pending
	ah.SpoolHighPending = st.HighPending
	ah.SpoolBytes = st.Bytes
	ah.SpoolHighBytes = st.HighBytes
	ah.SpoolHighDropped = st.HighDropped
	ah.SpoolQuarantined = st.Quarantined
	ah.SpoolQuarantineFailed = st.QuarantineFailed
	ah.SpoolDeleteSyncFailed = st.DeleteSyncFailed
	ah.SpoolMissing = st.Missing
	ah.SpoolOversized = st.Oversized
	ah.QuarantineAtomicMoveUnsupported = QuarantineAtomicMoveUnsupported()
	// 清理不确定是"当前状态"：最近一次删除目录同步失败后尚无成功同步才为 true，后续成功即恢复；
	// 累计失败次数仅作历史指标，不代表当前仍未清理完成。
	spUncertain, spFailAt, spSuccAt := spoolCleanupStatus()
	ah.DeliveryCleanupUncertain = spUncertain || walCleanupUncertain
	ah.LastCleanupSyncFailedAt = laterTime(spFailAt, walCleanupFailAt)
	ah.LastCleanupSyncSuccessAt = laterTime(spSuccAt, walCleanupSuccAt)
	if rm != nil {
		if since := rm.DegradedSince(); !since.IsZero() {
			ah.DegradedSince = since
			if d := now.Sub(since); d > 0 {
				ah.DegradedDurationSec = int64(d / time.Second)
			}
		}
	}
	return ah
}

func highEventIDs(events []model.BehaviorEvent) []string {
	var out []string
	for _, ev := range events {
		if isHighPriority(ev) && ev.EventID != "" {
			out = append(out, ev.EventID)
		}
	}
	return out
}

func incidentIDs(nodes []model.IntrusionNode) []string {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n.IncidentID != "" {
			out = append(out, n.IncidentID)
		}
	}
	return out
}

func highSignalIDs(nodes []model.IntrusionNode) []string {
	var out []string
	for _, n := range nodes {
		for _, ev := range n.Signals {
			if isHighPriority(ev) && ev.EventID != "" {
				out = append(out, ev.EventID)
			}
		}
	}
	return out
}

// incidentSeqState 持久化的 Agent 上报实例 ID 与批次序号计数。
type incidentSeqState struct {
	InstanceID string `json:"instance_id"`
	NextSeq    uint64 `json:"next_seq"`
}

func incidentSeqPath(stateDir string) string {
	return filepath.Join(stateDir, "incident-seq.json")
}

// loadOrInitIncidentSeq 加载或初始化 Agent 上报实例 ID 与批次序号。
// 实例 ID 与序号计数随状态目录持久化（并与 Spool 中的 IncidentReport 一起携带），
// 重启后继续使用同一实例与递增序号。错误处理按原因区分，不能一律当成"需要创建新实例"：
//   - 文件不存在（os.ErrNotExist）：允许初始化新实例，并生成独立完整性告警（身份重置）；
//   - 文件存在但 JSON 损坏/缺少实例 ID：拒绝启动，需人工核对并备份/移除该文件；
//   - 权限不足、磁盘 I/O 等读取错误：拒绝启动，避免临时读取异常导致新建实例、切换序号空间；
//   - 初始化持久化失败：返回错误，由启动流程拒绝启动。
func loadOrInitIncidentSeq(stateDir string) (instanceID string, nextSeq uint64, loaded bool, err error) {
	path := incidentSeqPath(stateDir)
	b, rerr := os.ReadFile(path)
	switch {
	case rerr == nil:
		var st incidentSeqState
		if jerr := json.Unmarshal(b, &st); jerr != nil {
			return "", 0, false, fmt.Errorf("上报序号状态文件损坏（%s）：拒绝启动并自动生成新实例，以免复用或覆盖历史序号；请人工核对后备份/移除该文件再启动: %w", path, jerr)
		}
		if st.InstanceID == "" {
			return "", 0, false, fmt.Errorf("上报序号状态文件缺少实例 ID（%s）：拒绝启动，请人工核对后备份/移除该文件再启动", path)
		}
		return st.InstanceID, st.NextSeq, true, nil
	case errors.Is(rerr, os.ErrNotExist):
		// 序号状态文件缺失但存在 Pending Batch：不得自动生成新实例，进入人工完整性恢复流程。
		if _, perr := os.Stat(incidentPendingBatchPath(stateDir)); perr == nil {
			return "", 0, false, fmt.Errorf("上报序号状态文件缺失，但存在待确认 Pending Batch（%s）：拒绝自动生成新实例，请人工核对恢复 incident-seq.json 或备份/移除 Pending Batch 后再启动", incidentPendingBatchPath(stateDir))
		} else if !errors.Is(perr, os.ErrNotExist) {
			return "", 0, false, fmt.Errorf("检查 Pending Batch 失败: %w", perr)
		}
		instanceID = randomHex(8)
		if serr := saveIncidentSeq(stateDir, instanceID, 0); serr != nil {
			return "", 0, false, fmt.Errorf("初始化上报序号状态失败: %w", serr)
		}
		// 实例身份重置/新建必须显式告警，不能静默处理。
		fmt.Fprintf(os.Stderr, "[agent][INTEGRITY] incident_instance_reset: 未找到上报序号状态文件(%s)，已生成新实例 instance=%s；若此前存在历史实例或待补发批次，将形成新的序号空间，请核对 Spool\n", path, instanceID)
		return instanceID, 0, false, nil
	default:
		return "", 0, false, fmt.Errorf("读取上报序号状态文件失败（%s）：拒绝启动，避免读取异常时误建新实例导致序号空间切换: %w", path, rerr)
	}
}

// prepareIncidentSeq 为下一份入侵节点报告分配并持久化批次序号。
// 持久化（含父目录 fsync）成功后才推进序号；失败时返回原序号与错误，调用方不得发送该批次。
func prepareIncidentSeq(stateDir, instanceID string, lastSeq uint64) (uint64, error) {
	if lastSeq == math.MaxUint64 {
		return lastSeq, errors.New("上报批次序号已达上限")
	}
	next := lastSeq + 1
	if err := saveIncidentSeq(stateDir, instanceID, next); err != nil {
		return lastSeq, err
	}
	return next, nil
}

// saveIncidentSeq 原子持久化实例 ID 与已使用的最大批次序号：
// 独占临时文件 → 完整写入 → fsync 临时文件 → 关闭 → rename 原子替换 → fsync 父目录。
// 父目录 fsync 失败同样返回错误（rename 后的目录项未获得掉电持久化保证，不能视为已可靠保存）。
func saveIncidentSeq(stateDir, instanceID string, nextSeq uint64) error {
	data, err := json.Marshal(incidentSeqState{InstanceID: instanceID, NextSeq: nextSeq})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return fmt.Errorf("创建状态目录失败: %w", err)
	}
	f, err := os.CreateTemp(stateDir, "incident-seq-*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时序号文件失败: %w", err)
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("设置临时序号文件权限失败: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("写入临时序号文件失败: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync 临时序号文件失败: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("关闭临时序号文件失败: %w", err)
	}
	path := incidentSeqPath(stateDir)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("替换序号文件失败: %w", err)
	}
	if err := syncDirFn(stateDir); err != nil {
		return fmt.Errorf("序号文件父目录 fsync 失败（rename 结果未获持久化保证）: %w", err)
	}
	return nil
}

// detectHistoricalIncidentData 检查是否存在历史待确认入侵批次数据：
// 包括 Pending Batch 文件（含已保留的损坏/冲突副本）与 Spool 中 incident-*.json 文件。
// 序号状态文件缺失时若存在这些数据，必须拒绝自动生成新实例并进入人工恢复流程。
func detectHistoricalIncidentData(stateDir, spoolDir string) (pendingExists bool, spoolIncidentFiles int, err error) {
	matches, gerr := filepath.Glob(filepath.Join(stateDir, "incident-pending-batch*.json"))
	if gerr != nil {
		return false, 0, gerr
	}
	if len(matches) > 0 {
		pendingExists = true
	}
	entries, rerr := os.ReadDir(spoolDir)
	if errors.Is(rerr, os.ErrNotExist) {
		return pendingExists, 0, nil
	}
	if rerr != nil {
		return false, 0, rerr
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "incident-") && strings.HasSuffix(name, ".json") {
			spoolIncidentFiles++
		}
	}
	return pendingExists, spoolIncidentFiles, nil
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

// buildCollectStatus 生成本轮采集健康状态（各采集源状态/降级/丢失事件）。
func buildCollectStatus(root *fsutil.Root, tailer *behavior.AuditTailer, opt Options, now time.Time) model.CollectStatus {
	cs := model.CollectStatus{LastSuccess: now}
	if root != nil && root.Exists("/proc") {
		cs.ProcessSource = model.SourceStatus{State: "ok", LastEvent: now}
	} else {
		cs.ProcessSource = model.SourceStatus{State: "unavailable", Reason: "/proc 不可读或离线根目录缺少 /proc"}
		cs.Degraded = true
	}
	if root == nil || !root.IsLive() {
		// 离线根目录模式：文件/网络/audit 源不适用。
		cs.FileSource = model.SourceStatus{State: "disabled", Reason: "离线根目录模式"}
		cs.NetworkSource = model.SourceStatus{State: "disabled", Reason: "离线根目录模式"}
		cs.AuditSource = model.SourceStatus{State: "disabled", Reason: "离线根目录模式"}
		cs.EBPFSource = model.SourceStatus{State: "disabled", Reason: "离线根目录模式"}
		return cs
	}
	cs.EBPFSource = model.SourceStatus{State: "disabled", Reason: "未启用 eBPF（可选增强）"}
	if !opt.AuditEnabled || tailer == nil {
		cs.AuditSource = model.SourceStatus{State: "disabled", Reason: "auditd 采集已关闭"}
		cs.FileSource = model.SourceStatus{State: "disabled", Reason: "auditd 采集已关闭"}
		cs.NetworkSource = model.SourceStatus{State: "disabled", Reason: "auditd 采集已关闭"}
		return cs
	}
	if !tailer.Available() {
		reason := "audit.log 不存在或不可读（未配置 auditd），文件/网络事件源不可用"
		cs.AuditSource = model.SourceStatus{State: "unavailable", Reason: reason}
		cs.FileSource = model.SourceStatus{State: "unavailable", Reason: "依赖 auditd"}
		cs.NetworkSource = model.SourceStatus{State: "unavailable", Reason: "依赖 auditd"}
		return cs
	}
	cs.AuditSource = model.SourceStatus{State: "ok", LastEvent: now}
	cs.FileSource = model.SourceStatus{State: "ok", LastEvent: now}
	cs.NetworkSource = model.SourceStatus{State: "ok", LastEvent: now}
	return cs
}

var errNoServer = errors.New("未配置服务端地址")

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
