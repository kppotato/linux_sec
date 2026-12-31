// Package config 提供巡检配置加载。支持一个精简的 YAML 子集
// （顶层 key: value、行内列表 [a, b]、块列表 "- item"、# 注释），
// 不引入第三方依赖，保证离线可编译。
package config

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config 巡检配置。
type Config struct {
	// ConfigVersion 配置版本号（用于签名校验后的单调递增/防回滚核对，默认 0 表示未启用版本核对）。
	ConfigVersion int `yaml:"config_version"`
	// RecentDays 判定“近期变更”的天数窗口，默认 7。
	RecentDays int `yaml:"recent_days"`
	// LogDays 日志回溯天数（仅用于提示），默认 7。
	LogDays int `yaml:"log_days"`
	// MaxFileSize 单文件读取上限（字节），默认 8MB。
	MaxFileSize int64 `yaml:"max_file_size"`
	// SUIDDirs SUID/SGID 扫描目录，默认常见系统与可写目录。
	SUIDDirs []string `yaml:"suid_dirs"`
	// RecentDirs 近期变更扫描目录。
	RecentDirs []string `yaml:"recent_dirs"`
	// WhitelistIPs 登录/爆破白名单 IP。
	WhitelistIPs []string `yaml:"whitelist_ips"`
	// WhitelistUsers 账号白名单用户（不参与弱口令/空口令等告警）。
	WhitelistUsers []string `yaml:"whitelist_users"`
	// ExcludePaths 检查时忽略的路径前缀。
	ExcludePaths []string `yaml:"exclude_paths"`
	// EnabledChecks 仅运行这些检查项（为空表示全部）。
	EnabledChecks []string `yaml:"enabled_checks"`
	// DisabledChecks 跳过的检查项。
	DisabledChecks []string `yaml:"disabled_checks"`
	// MaxFindingsPerCheck 单个检查项最多输出的发现数（防刷屏），默认 200。
	MaxFindingsPerCheck int `yaml:"max_findings_per_check"`
	// AuthLogFiles 认证日志候选路径。
	AuthLogFiles []string `yaml:"auth_log_files"`
	// SuspiciousPorts 需要关注的监听端口。
	SuspiciousPorts []int `yaml:"suspicious_ports"`
	// Behavior 行为监测与入侵节点聚合参数（v1.1）。
	Behavior BehaviorConfig `yaml:"behavior"`
	// Performance 性能保护与自适应降级参数（P0）。
	Performance PerformanceConfig `yaml:"performance"`
	// ServiceRoles 可配置服务角色与短期例外（默认空：只观察不豁免）。
	ServiceRoles []ServiceRoleConfig `yaml:"service_roles"`
	// ServiceRolesVersion 服务角色策略版本（默认 v1）。
	ServiceRolesVersion string `yaml:"service_roles_version"`
	// ServiceRolesDigest 服务角色策略规范化摘要（配置变更审计）。
	ServiceRolesDigest string `yaml:"-"`
}

// PerformanceConfig 性能保护参数。
type PerformanceConfig struct {
	// Enabled 是否启用资源预算与自适应降级（默认 true）。
	Enabled bool `yaml:"enabled"`
	// MaxProcScanMS 单轮 /proc 扫描时间预算（毫秒，默认 150）。
	MaxProcScanMS int `yaml:"max_proc_scan_ms"`
	// MaxProcScan 单轮 /proc 最多采集进程数（默认 2000）。
	MaxProcScan int `yaml:"max_proc_scan"`
	// PressureRSSMB / CriticalRSSMB Agent RSS 压力与严重压力阈值（MB）。
	PressureRSSMB int `yaml:"pressure_rss_mb"`
	// CriticalRSSMB Agent RSS 严重压力阈值（MB）。
	CriticalRSSMB int `yaml:"critical_rss_mb"`
	// MaxSpoolPerRound 单轮最多补发的暂存上报文件数（默认 64）。
	MaxSpoolPerRound int `yaml:"max_spool_per_round"`
	// MaxMemoryMB / MaxMemoryPercent Agent 内存绝对上限与主机内存比例上限（取更严格者）。
	MaxMemoryMB      int     `yaml:"max_memory_mb"`
	MaxMemoryPercent float64 `yaml:"max_memory_percent"`
	// MaxProcStateProcs / MaxProcMapsBytes / MaxProcFDs 服务进程深检上限。
	MaxProcStateProcs int   `yaml:"max_proc_state_procs"`
	MaxProcMapsBytes  int64 `yaml:"max_proc_maps_bytes"`
	MaxProcFDs        int   `yaml:"max_proc_fds"`
	// MaxWorkers 并发深检 worker 上限（1~8，默认 2；压力模式下自动减半，critical 暂停深检）。
	MaxWorkers int `yaml:"max_workers"`
	// Audit 跨批组装与读取上限。
	AuditMaxPending      int   `yaml:"audit_max_pending"`
	AuditMaxEmitted      int   `yaml:"audit_max_emitted"`
	AuditPendingTTL      int   `yaml:"audit_pending_ttl_sec"`
	AuditMaxBytesPerPoll int64 `yaml:"audit_max_bytes_per_poll"`
	// Spool 磁盘容量保护参数。
	SpoolMaxBytes int64 `yaml:"spool_max_bytes"`
	// SpoolHighMaxBytes 高危事件 spool 独立容量预算（普通事件不能挤占；高危满时拒绝新事件，不淘汰旧高危证据）。
	SpoolHighMaxBytes int64 `yaml:"spool_high_max_bytes"`
	SpoolMaxFileBytes int64 `yaml:"spool_max_file_bytes"`
	SpoolMaxAgeDays   int   `yaml:"spool_max_age_days"`
}

// BehaviorConfig 行为监测配置。
type BehaviorConfig struct {
	// DedupWindowMin 同一行为事件指纹去重窗口（分钟，默认 5）。
	DedupWindowMin int `yaml:"dedup_window_min"`
	// QuietAfterMin 入侵节点无后续行为多久转 quiet（分钟，默认 15）。
	QuietAfterMin int `yaml:"quiet_after_min"`
	// IncidentWindowSec 同一入侵事件聚合窗口（秒，默认 60）。
	IncidentWindowSec int `yaml:"incident_window_sec"`
	// AuditLog auditd 日志路径（默认 /var/log/audit/audit.log）。
	AuditLog string `yaml:"audit_log"`
	// AuditEnabled 是否启用 auditd 采集（默认 true；无日志时自动降级）。
	AuditEnabled bool `yaml:"audit_enabled"`
	// AuditRulesFile 受控 Audit 规则清单路径（用于核对有效规则，默认 /etc/audit/rules.d/sentinel.rules）。
	AuditRulesFile string `yaml:"audit_rules_file"`
	// AuditHealthIntervalSec 有效规则和内核 Audit 状态核验周期（秒，默认 15）。
	AuditHealthIntervalSec int `yaml:"audit_health_interval_sec"`
	// AuditProbeEnabled 是否启用受控端到端采集验证（默认 false）。
	AuditProbeEnabled bool `yaml:"audit_probe_enabled"`
	// AuditProbeIntervalSec 受控端到端采集验证周期（秒，默认 300）。
	AuditProbeIntervalSec int `yaml:"audit_probe_interval_sec"`
	// ProcStateEnabled 是否开启服务进程自身状态监测（默认 true）。
	ProcStateEnabled bool `yaml:"proc_state_enabled"`
	// MaxEventsPerContainerPerMin 单容器每分钟普通事件展示上限（高危不丢弃）。
	MaxEventsPerContainerPerMin int `yaml:"max_events_per_container_per_min"`
	// SensitiveBaselineEnabled 是否启用敏感文件完整性基线核验（默认 false；需显式审批初始化）。
	SensitiveBaselineEnabled bool `yaml:"sensitive_baseline_enabled"`
	// SensitiveBaselineIntervalSec 敏感文件基线核验周期（秒，默认 60）。
	SensitiveBaselineIntervalSec int `yaml:"sensitive_baseline_interval_sec"`
	// SensitiveBaselineFiles 参与基线核验的敏感文件清单（为空时用默认清单）。
	SensitiveBaselineFiles []string `yaml:"sensitive_baseline_files"`
}

// Default 返回默认配置。
func Default() *Config {
	return &Config{
		RecentDays:          7,
		LogDays:             7,
		MaxFileSize:         8 << 20,
		MaxFindingsPerCheck: 200,
		SUIDDirs:            []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local", "/opt", "/tmp", "/var/tmp", "/dev/shm", "/home"},
		RecentDirs:          []string{"/etc", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin", "/root/.ssh", "/var/spool/cron"},
		AuthLogFiles:        []string{"/var/log/secure", "/var/log/auth.log", "/var/log/auth.log.1", "/var/log/secure-2*"},
		SuspiciousPorts:     []int{4444, 4445, 1337, 31337, 6667, 6666, 5555, 8888, 9001, 1080, 3389, 5900, 6379, 11211, 27017},
		WhitelistUsers:      []string{"root"},
		Behavior: BehaviorConfig{
			DedupWindowMin:               5,
			QuietAfterMin:                15,
			IncidentWindowSec:            60,
			AuditLog:                     "/var/log/audit/audit.log",
			AuditEnabled:                 true,
			AuditRulesFile:               "/etc/audit/rules.d/sentinel.rules",
			AuditHealthIntervalSec:       15,
			AuditProbeEnabled:            false,
			AuditProbeIntervalSec:        300,
			ProcStateEnabled:             true,
			MaxEventsPerContainerPerMin:  20,
			SensitiveBaselineEnabled:     false,
			SensitiveBaselineIntervalSec: 60,
		},
		ServiceRolesVersion: serviceRolesDigestVersion,
		Performance: PerformanceConfig{
			Enabled:              true,
			MaxProcScanMS:        150,
			MaxProcScan:          2000,
			PressureRSSMB:        120,
			CriticalRSSMB:        200,
			MaxSpoolPerRound:     64,
			MaxMemoryPercent:     2,
			MaxProcStateProcs:    64,
			MaxProcMapsBytes:     1 << 20,
			MaxProcFDs:           512,
			MaxWorkers:           2,
			AuditMaxPending:      256,
			AuditMaxEmitted:      4096,
			AuditPendingTTL:      30,
			AuditMaxBytesPerPoll: 1 << 20,
			SpoolMaxBytes:        100 << 20,
			SpoolHighMaxBytes:    32 << 20,
			SpoolMaxFileBytes:    256 << 10,
			SpoolMaxAgeDays:      7,
		},
	}
}

// Load 加载配置文件；路径不存在时返回默认配置与 nil 错误。
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return Default(), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Default(), nil
		}
		return nil, err
	}
	return Parse(data)
}

// Parse 从已读取的配置字节解析配置。
// 与 Load 分离以便 Agent 对同一份字节先做签名校验再解析，避免验签与解析之间的 TOCTOU。
func Parse(data []byte) (*Config, error) {
	cfg := Default()
	kv := map[string][]string{}
	var serviceRoleLines []string
	inServiceRoles := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	currentKey := ""
	for sc.Scan() {
		raw := sc.Text()
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		line := strings.TrimSpace(stripComment(raw))
		if line == "" {
			continue
		}
		if indent == 0 {
			inServiceRoles = line == "service_roles:" || strings.HasPrefix(line, "service_roles: ")
			if inServiceRoles {
				currentKey = ""
				continue
			}
		}
		if inServiceRoles {
			if indent == 0 {
				inServiceRoles = false
			} else {
				serviceRoleLines = append(serviceRoleLines, raw)
				continue
			}
		}
		if strings.HasPrefix(line, "- ") || line == "-" {
			if currentKey == "" {
				continue
			}
			item := strings.TrimSpace(strings.TrimPrefix(line, "-"))
			kv[currentKey] = append(kv[currentKey], unquote(item))
			continue
		}
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		currentKey = key
		if val == "" {
			// 可能是块列表开始
			if _, ok := kv[key]; !ok {
				kv[key] = nil
			}
			continue
		}
		if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
			inner := strings.TrimSpace(val[1 : len(val)-1])
			if inner != "" {
				for _, part := range strings.Split(inner, ",") {
					kv[key] = append(kv[key], unquote(strings.TrimSpace(part)))
				}
			}
			continue
		}
		kv[key] = []string{unquote(val)}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	roles, err := parseServiceRoles(serviceRoleLines)
	if err != nil {
		return nil, fmt.Errorf("service_roles 配置校验失败: %w", err)
	}
	cfg.ServiceRoles = roles
	cfg.ServiceRolesDigest = ServiceRolesDigest(roles)
	if v := kv["service_roles_version"]; len(v) > 0 && strings.TrimSpace(v[0]) != "" {
		cfg.ServiceRolesVersion = strings.TrimSpace(v[0])
	}

	for k, vs := range kv {
		if len(vs) == 0 {
			continue
		}
		v := vs[0]
		switch k {
		case "config_version":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				cfg.ConfigVersion = n
			}
		case "recent_days":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.RecentDays = n
			}
		case "log_days":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.LogDays = n
			}
		case "max_file_size":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				cfg.MaxFileSize = n
			}
		case "max_findings_per_check":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.MaxFindingsPerCheck = n
			}
		case "suid_dirs":
			cfg.SUIDDirs = vs
		case "recent_dirs":
			cfg.RecentDirs = vs
		case "whitelist_ips":
			cfg.WhitelistIPs = vs
		case "whitelist_users":
			cfg.WhitelistUsers = vs
		case "exclude_paths":
			cfg.ExcludePaths = vs
		case "enabled_checks":
			cfg.EnabledChecks = vs
		case "disabled_checks":
			cfg.DisabledChecks = vs
		case "auth_log_files":
			cfg.AuthLogFiles = vs
		case "suspicious_ports":
			var ports []int
			for _, s := range vs {
				if n, err := strconv.Atoi(s); err == nil {
					ports = append(ports, n)
				}
			}
			if len(ports) > 0 {
				cfg.SuspiciousPorts = ports
			}
		case "dedup_window_min":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Behavior.DedupWindowMin = n
			}
		case "quiet_after_min":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Behavior.QuietAfterMin = n
			}
		case "incident_window_sec":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Behavior.IncidentWindowSec = n
			}
		case "audit_log":
			if v != "" {
				cfg.Behavior.AuditLog = v
			}
		case "audit_enabled":
			cfg.Behavior.AuditEnabled = parseBool(v, cfg.Behavior.AuditEnabled)
		case "audit_rules_file":
			if v != "" {
				cfg.Behavior.AuditRulesFile = v
			}
		case "audit_health_interval_sec":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Behavior.AuditHealthIntervalSec = n
			}
		case "audit_probe_enabled":
			cfg.Behavior.AuditProbeEnabled = parseBool(v, cfg.Behavior.AuditProbeEnabled)
		case "audit_probe_interval_sec":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Behavior.AuditProbeIntervalSec = n
			}
		case "proc_state_enabled":
			cfg.Behavior.ProcStateEnabled = parseBool(v, cfg.Behavior.ProcStateEnabled)
		case "max_events_per_container_per_min":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Behavior.MaxEventsPerContainerPerMin = n
			}
		case "sensitive_baseline_enabled":
			cfg.Behavior.SensitiveBaselineEnabled = parseBool(v, cfg.Behavior.SensitiveBaselineEnabled)
		case "sensitive_baseline_interval_sec":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Behavior.SensitiveBaselineIntervalSec = n
			}
		case "sensitive_baseline_files":
			var files []string
			for _, s := range vs {
				if p := strings.TrimSpace(s); strings.HasPrefix(p, "/") {
					files = append(files, p)
				}
			}
			if len(files) > 0 {
				cfg.Behavior.SensitiveBaselineFiles = files
			}
		case "performance_enabled":
			cfg.Performance.Enabled = parseBool(v, cfg.Performance.Enabled)
		case "max_proc_scan_ms":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.MaxProcScanMS = n
			}
		case "max_proc_scan":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.MaxProcScan = n
			}
		case "pressure_rss_mb":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.PressureRSSMB = n
			}
		case "critical_rss_mb":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.CriticalRSSMB = n
			}
		case "max_spool_per_round":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.MaxSpoolPerRound = n
			}
		case "max_memory_mb":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.MaxMemoryMB = n
			}
		case "max_memory_percent":
			if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 && f <= 100 {
				cfg.Performance.MaxMemoryPercent = f
			}
		case "max_proc_state_procs":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.MaxProcStateProcs = n
			}
		case "max_proc_maps_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				cfg.Performance.MaxProcMapsBytes = n
			}
		case "max_proc_fds":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.MaxProcFDs = n
			}
		case "max_workers":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.MaxWorkers = n
			}
		case "audit_max_pending":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.AuditMaxPending = n
			}
		case "audit_max_emitted":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.AuditMaxEmitted = n
			}
		case "audit_pending_ttl_sec":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.AuditPendingTTL = n
			}
		case "audit_max_bytes_per_poll":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				cfg.Performance.AuditMaxBytesPerPoll = n
			}
		case "spool_max_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				cfg.Performance.SpoolMaxBytes = n
			}
		case "spool_high_max_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				cfg.Performance.SpoolHighMaxBytes = n
			}
		case "spool_max_file_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				cfg.Performance.SpoolMaxFileBytes = n
			}
		case "spool_max_age_days":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.Performance.SpoolMaxAgeDays = n
			}
		}
	}
	return cfg, nil
}

func parseBool(v string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "yes", "on", "1":
		return true
	case "false", "no", "off", "0":
		return false
	}
	return def
}

func stripComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
					return line[:i]
				}
			}
		}
	}
	return line
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// Contains 判断列表是否包含目标（忽略大小写与首尾空白）。
func Contains(list []string, target string) bool {
	target = strings.TrimSpace(strings.ToLower(target))
	for _, s := range list {
		if strings.ToLower(strings.TrimSpace(s)) == target {
			return true
		}
	}
	return false
}

// ContainsInt 判断整型列表是否包含目标。
func ContainsInt(list []int, target int) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

// HasPrefixAny 判断路径是否命中任一前缀。
func HasPrefixAny(path string, prefixes []string) bool {
	for _, p := range prefixes {
		p = strings.TrimRight(strings.TrimSpace(p), "/")
		if p == "" {
			continue
		}
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// Validate 基础校验。
func (c *Config) Validate() error {
	if c.RecentDays <= 0 {
		return fmt.Errorf("recent_days 必须为正整数")
	}
	return nil
}
