package model

import "time"

// ---------------- 身份与统一事件模型（v1.1） ----------------

// ProcessKey 进程唯一身份：HostID + PID + StartTime，避免 PID 复用导致错误合并。
// Incomplete=true 表示无法确认 StartTime（如进程已退出、audit 日志未含启动时间），
// 此类身份绝不视为已确认的同一进程，也不参与按身份的跨源合并。
type ProcessKey struct {
	HostID     string `json:"host_id,omitempty"`
	PID        int    `json:"pid"`
	StartTime  uint64 `json:"start_time,omitempty"`
	Incomplete bool   `json:"incomplete,omitempty"`
}

// Key 返回可比较的字符串形式；不完整身份加 "?" 前缀，避免与已确认身份碰撞。
func (k ProcessKey) Key() string {
	prefix := ""
	if k.Incomplete {
		prefix = "?"
	}
	return prefix + k.HostID + "|" + itoa(k.PID) + "|" + utoa(k.StartTime)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func utoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// ContainerRef 容器引用：ID 为当前实例，Key 为逻辑身份（runtime|pod|name，不含实例 ID/IP/PID），
// InstanceKey 为运行实例身份（runtime|pod|id）；重建后 Key 可相同，InstanceKey 必须不同。
type ContainerRef struct {
	ID          string `json:"id,omitempty"`
	ShortID     string `json:"short_id,omitempty"`
	Name        string `json:"name,omitempty"`
	Runtime     string `json:"runtime,omitempty"`
	Pod         string `json:"pod,omitempty"`
	Image       string `json:"image,omitempty"`
	Key         string `json:"key,omitempty"`
	InstanceKey string `json:"instance_key,omitempty"`
}

// ProcRef 进程引用（用于告警与入侵节点展示）。
type ProcRef struct {
	PID     int        `json:"pid"`
	PPID    int        `json:"ppid,omitempty"`
	Comm    string     `json:"comm"`
	Exe     string     `json:"exe,omitempty"`
	Cmdline string     `json:"cmdline,omitempty"` // 已脱敏
	UID     int        `json:"uid"`
	Cwd     string     `json:"cwd,omitempty"`
	Key     ProcessKey `json:"key,omitempty"`
}

// ConnRef 连接引用（进程外联上下文）。
type ConnRef struct {
	Proto      string `json:"proto"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"`
	State      string `json:"state"`
	PID        int    `json:"pid,omitempty"`
	Process    string `json:"process,omitempty"`
}

// Evidence 结构化证据（值已脱敏）。
type Evidence struct {
	Kind  string `json:"kind"` // cmdline / exe / cwd / file / socket / parent / identity
	Value string `json:"value"`
}

// ExecEvent 进程执行事件（所有运行环境统一）。
type ExecEvent struct {
	EventID   string        `json:"event_id"`
	Time      time.Time     `json:"time"`
	Proc      ProcessKey    `json:"proc"`
	PPID      int           `json:"ppid"`
	PGID      int           `json:"pgid,omitempty"`
	UID       int           `json:"uid"`
	EUID      int           `json:"euid"`
	LoginUID  string        `json:"login_uid,omitempty"`  // audit SYSCALL auid：登录身份，不等同于进程 uid
	SessionID string        `json:"session_id,omitempty"` // audit SYSCALL ses：审计会话
	Comm      string        `json:"comm"`
	Exe       string        `json:"exe"`
	Cmdline   string        `json:"cmdline"` // 上报前脱敏
	Cwd       string        `json:"cwd,omitempty"`
	Container *ContainerRef `json:"container,omitempty"`
	Source    string        `json:"source"` // proc-host / proc-container / auditd / ebpf
	// TimeSource 事件时间基准：audit_ts（audit 记录时间戳）/ agent_wall（Agent 采集本机时间）。
	TimeSource string `json:"time_source,omitempty"`
	// Completeness 事件完整性：complete（收到 EOE）/ unverified（日志未启用 EOE，无法确认）/
	// expired（等待 EOE 超时，按不完整事件输出，不得当作完整事件）。仅 auditd 来源填写。
	Completeness string `json:"completeness,omitempty"`
	ExitCode     int    `json:"exit_code,omitempty"`
}

// FileEvent 文件操作事件（独立采集，不依赖命令行与 /proc/fd 轮询）。
type FileEvent struct {
	EventID      string        `json:"event_id"`
	Time         time.Time     `json:"time"`
	Proc         ProcessKey    `json:"proc"`
	PPID         int           `json:"ppid,omitempty"`
	UID          int           `json:"uid"`
	LoginUID     string        `json:"login_uid,omitempty"`  // audit SYSCALL auid：登录身份，不等同于进程 uid
	SessionID    string        `json:"session_id,omitempty"` // audit SYSCALL ses：审计会话
	Exe          string        `json:"exe,omitempty"`
	Comm         string        `json:"comm,omitempty"`
	Path         string        `json:"path"`
	Operation    string        `json:"operation"` // create / write / open_write / unlink / rename / chmod / truncate
	Success      bool          `json:"success"`
	OldPath      string        `json:"old_path,omitempty"`
	Dev          uint64        `json:"dev,omitempty"`   // audit PATH 记录中的设备号（文件身份，区分路径复用）
	Inode        uint64        `json:"inode,omitempty"` // audit PATH 记录中的 inode（文件身份，区分同路径重建）
	Container    *ContainerRef `json:"container,omitempty"`
	Source       string        `json:"source"` // auditd / ebpf
	TimeSource   string        `json:"time_source,omitempty"`
	Completeness string        `json:"completeness,omitempty"`
}

// FileID 返回文件稳定身份（dev|inode）；audit 未提供身份时返回空字符串，
// 调用方不得把空身份当作"同一个文件"。
func (f FileEvent) FileID() string {
	if f.Dev == 0 || f.Inode == 0 {
		return ""
	}
	return utoa(f.Dev) + "|" + utoa(f.Inode)
}

// NetEvent 网络连接事件。
type NetEvent struct {
	EventID      string        `json:"event_id"`
	Time         time.Time     `json:"time"`
	Proc         ProcessKey    `json:"proc"`
	PPID         int           `json:"ppid,omitempty"`
	LoginUID     string        `json:"login_uid,omitempty"`  // audit SYSCALL auid：登录身份
	SessionID    string        `json:"session_id,omitempty"` // audit SYSCALL ses：审计会话
	Exe          string        `json:"exe,omitempty"`
	Comm         string        `json:"comm,omitempty"`
	Proto        string        `json:"proto"` // tcp / tcp6 / udp / udp6
	LocalIP      string        `json:"local_ip"`
	LocalPort    int           `json:"local_port"`
	RemoteIP     string        `json:"remote_ip,omitempty"`
	RemotePort   int           `json:"remote_port,omitempty"`
	Direction    string        `json:"direction"` // outbound / inbound / listen
	State        string        `json:"state"`     // established / syn_sent / closed
	Success      bool          `json:"success"`
	FD           int           `json:"fd,omitempty"` // 进程 fd（用于反查 socket 类型 tcp/udp）
	Container    *ContainerRef `json:"container,omitempty"`
	Source       string        `json:"source"` // auditd / ebpf / proc-snapshot
	TimeSource   string        `json:"time_source,omitempty"`
	Completeness string        `json:"completeness,omitempty"`
}

// ProcState 服务进程自身状态快照（仅服务角色进程采集）。
type ProcState struct {
	Proc           ProcessKey    `json:"proc"`
	Comm           string        `json:"comm"`
	Container      *ContainerRef `json:"container,omitempty"`
	UID            int           `json:"uid"`
	EUID           int           `json:"euid"`
	CapEff         string        `json:"cap_eff,omitempty"`
	Cwd            string        `json:"cwd,omitempty"`
	Exe            string        `json:"exe,omitempty"`
	MappedFiles    []string      `json:"mapped_files,omitempty"`
	AnonExec       []string      `json:"anon_exec,omitempty"`
	OpenWrite      []string      `json:"open_write,omitempty"`
	MapsIncomplete bool          `json:"maps_incomplete,omitempty"` // maps 读取超限/失败：不得据此判定原有映射消失
	FDIncomplete   bool          `json:"fd_incomplete,omitempty"`   // FD 遍历超限/失败：不得据此判定原有 FD 消失
	ObservedAt     time.Time     `json:"observed_at"`
}

// SourceStatus 单个采集源健康状态。
type SourceStatus struct {
	State     string    `json:"state"` // ok / partial / degraded / overloaded / unavailable / disabled
	Reason    string    `json:"reason,omitempty"`
	Events    int64     `json:"events,omitempty"`
	LastEvent time.Time `json:"last_event,omitempty"`
}

// PerfStatus Agent 自身性能与资源预算状态（随心跳上报）。
// 区分 Agent 自身队列丢弃（QueueDropped）与 Linux audit 内核事件丢失（AuditLost）。
type PerfStatus struct {
	Mode                            string           `json:"mode"` // normal / pressure / critical
	AgentCPUPercent                 float64          `json:"agent_cpu_percent"`
	AgentUserCPUPercent             float64          `json:"agent_user_cpu_percent,omitempty"`
	AgentSystemCPUPercent           float64          `json:"agent_system_cpu_percent,omitempty"`
	AgentMemoryRSSBytes             int64            `json:"agent_memory_rss_bytes"`
	AgentMemoryLimitBytes           int64            `json:"agent_memory_limit_bytes,omitempty"`
	AgentGoroutines                 int              `json:"agent_goroutines"`
	AgentNice                       int              `json:"agent_nice,omitempty"`
	MaxWorkers                      int              `json:"max_workers"`
	QueueLength                     int              `json:"event_queue_length"`
	QueueCapacity                   int              `json:"event_queue_capacity"`
	QueueDropped                    int64            `json:"event_queue_dropped_total"`
	SpoolDropped                    int64            `json:"spool_dropped_total,omitempty"`
	SpoolHighDropped                int64            `json:"spool_high_dropped_total,omitempty"`
	SpoolQuarantined                int64            `json:"spool_quarantined_total,omitempty"`
	SpoolQuarantineFailed           int64            `json:"spool_quarantine_failed_total,omitempty"`
	SpoolDeleteSyncFailed           int64            `json:"spool_delete_sync_failed_total,omitempty"`
	SpoolMissing                    int64            `json:"spool_missing_total,omitempty"`
	SpoolOversized                  int64            `json:"spool_oversized_total,omitempty"`
	WALMissing                      int64            `json:"wal_missing_total,omitempty"`
	WALOversized                    int64            `json:"wal_oversized_total,omitempty"`
	QuarantineAtomicMoveUnsupported int64            `json:"quarantine_atomic_move_unsupported_total,omitempty"`
	QuarantineMoveErrors            map[string]int64 `json:"quarantine_move_errors,omitempty"`
	QuarantineCooldownFS            int              `json:"quarantine_cooldown_fs,omitempty"`
	QuarantineCooldownEvictions     int64            `json:"quarantine_cooldown_evictions_total,omitempty"`
	QuarantineCooldownCapacity      int              `json:"quarantine_cooldown_capacity,omitempty"`
	QuarantineCooldownActive        int              `json:"quarantine_cooldown_active,omitempty"`
	QuarantineCooldownRecent5M      int64            `json:"quarantine_cooldown_evictions_recent_5m,omitempty"`
	QuarantineCooldownLastEviction  time.Time        `json:"quarantine_cooldown_last_eviction_at,omitempty"`
	BackgroundDeferredTasks         int64            `json:"background_deferred_tasks_total,omitempty"`
	BackgroundTimeoutTasks          int64            `json:"background_timeout_tasks_total,omitempty"`
	BackgroundInFlightTasks         int              `json:"background_in_flight_tasks,omitempty"`
	BackgroundMaxTaskDurationMS     int64            `json:"background_max_task_duration_ms,omitempty"`
	BackgroundCrossGenerationTasks  int64            `json:"background_cross_generation_tasks_total,omitempty"`
	BackgroundReadBytes             int64            `json:"background_read_bytes_total,omitempty"`
	BackgroundDurationMS            int64            `json:"background_duration_ms_total,omitempty"`
	DeliveryCleanupUncertain        bool             `json:"delivery_cleanup_uncertain,omitempty"`
	LastCleanupSyncFailedAt         time.Time        `json:"last_cleanup_sync_failed_at,omitempty"`
	LastCleanupSyncSuccessAt        time.Time        `json:"last_cleanup_sync_success_at,omitempty"`
	WALPending                      int              `json:"wal_pending_total,omitempty"`
	WALMaxPending                   int              `json:"wal_pending_max,omitempty"`
	WALBytes                        int64            `json:"wal_bytes,omitempty"`
	WALOldestWaitSec                int64            `json:"wal_oldest_wait_sec,omitempty"`
	WALPersistFailed                int64            `json:"wal_persist_failed_total,omitempty"`
	WALWriteFailed                  int64            `json:"wal_write_failed_total,omitempty"`
	WALReadFailed                   int64            `json:"wal_read_failed_total,omitempty"`
	WALCorrupted                    int64            `json:"wal_corrupted_total,omitempty"`
	WALQuarantined                  int64            `json:"wal_quarantined_total,omitempty"`
	WALQuarantineFailed             int64            `json:"wal_quarantine_failed_total,omitempty"`
	WALIndexFailed                  int64            `json:"wal_index_failed_total,omitempty"`
	WALSyncFailed                   int64            `json:"wal_sync_failed_total,omitempty"`
	WALRetry                        int64            `json:"wal_retry_total,omitempty"`
	WALCapacityPercent              float64          `json:"wal_capacity_percent,omitempty"`
	WALNearFull                     bool             `json:"wal_near_full,omitempty"`
	HighEventEnqueued               int64            `json:"high_event_enqueued_total,omitempty"`
	HighEventPersisted              int64            `json:"high_event_persisted_total,omitempty"`
	HighEventReported               int64            `json:"high_event_reported_total,omitempty"`
	HighEventAcked                  int64            `json:"high_event_acked_total,omitempty"`
	HighEventLost                   int64            `json:"high_event_lost_total,omitempty"`
	LowEventLost                    int64            `json:"low_event_lost_total,omitempty"`
	AuditBacklog                    int64            `json:"audit_backlog,omitempty"`
	AuditBacklogLimit               int64            `json:"audit_backlog_limit,omitempty"`
	AuditLost                       int64            `json:"audit_lost_total,omitempty"`
	AuditLostDelta                  int64            `json:"audit_lost_delta,omitempty"`
	AuditLogGapBytes                int64            `json:"audit_log_gap_bytes,omitempty"` // 日志轮转/读取缺口字节，非内核 lost 事件
	ProcScanDurationMS              int64            `json:"proc_scan_duration_ms,omitempty"`
	ProcScanMaxMS                   int64            `json:"proc_scan_max_ms,omitempty"`
	ProcScanCount                   int              `json:"proc_scan_count,omitempty"`
	DeepScanSkipped                 int64            `json:"deep_scan_skipped_total,omitempty"`
	ProcfsBytesRead                 int64            `json:"procfs_bytes_read_total,omitempty"`
	ProcfsReadCalls                 int64            `json:"procfs_read_calls_total,omitempty"`
	ProcfsReadlinkCalls             int64            `json:"procfs_readlink_calls_total,omitempty"`
	ProcMapsReads                   int64            `json:"proc_maps_reads_total,omitempty"`
	ProcFDReads                     int64            `json:"proc_fd_reads_total,omitempty"`
	ProcCoverage                    *ProcCoverage    `json:"proc_scan,omitempty"`
	// 业务影响/宿主机压力指标：Agent 自身占用不高不代表宿主机没有压力。
	MonitorOverheadRatio      float64 `json:"monitor_overhead_ratio,omitempty"`       // Agent CPU 占整机 CPU 容量比例（agent_cpu_percent / (100*NumCPU)）
	HostCPUPercent            float64 `json:"host_cpu_percent,omitempty"`             // 宿主机 CPU 使用率（不含 iowait）
	HostIOWaitPercent         float64 `json:"host_iowait_percent,omitempty"`          // 宿主机 I/O 等待占比
	HostMemAvailablePercent   float64 `json:"host_mem_available_percent,omitempty"`   // 宿主机可用内存占比（MemAvailable/MemTotal）
	HostPressureCPUAvg10      float64 `json:"host_pressure_cpu_avg10,omitempty"`      // /proc/pressure/cpu some avg10
	HostPressureIOAvg10       float64 `json:"host_pressure_io_avg10,omitempty"`       // /proc/pressure/io some avg10
	CgroupCPUThrottledPercent float64 `json:"cgroup_cpu_throttled_percent,omitempty"` // cgroup CPU 限流时间占比
	AgentDiskWriteBytes       int64   `json:"agent_disk_write_bytes,omitempty"`       // Agent 本轮磁盘写入字节增量
	DegradeReason             string  `json:"degrade_reason,omitempty"`
}

// ProcCoverage 服务进程深度扫描覆盖率统计。
// 口径：仅描述服务进程 maps/fd/fdinfo 深度检查的覆盖情况，不代表整体安全覆盖率。
type ProcCoverage struct {
	TotalProcesses   int      `json:"total_processes"`
	ServiceProcesses int      `json:"service_processes"`
	DeepScanned      int      `json:"deep_scanned"`
	Skipped          int      `json:"skipped"`
	Failed           int      `json:"failed"`
	Truncated        bool     `json:"truncated"`
	Partial          bool     `json:"partial"`
	Complete         bool     `json:"complete"`
	SnapshotComplete bool     `json:"snapshot_complete"`       // 进程枚举是否完整（只有完整才允许清理退出进程基线）
	DeepScanComplete bool     `json:"deep_scan_complete"`      // 本轮枚举到的服务进程深度检查是否全部完成
	DeepCoverage     float64  `json:"deep_coverage"`           // 深检覆盖率 = deep_scanned / service_processes
	MapsScanned      int      `json:"maps_scanned,omitempty"`  // 本轮实际读取 maps 的服务进程数
	FDScanned        int      `json:"fd_scanned,omitempty"`    // 本轮实际读取 fd/fdinfo 的服务进程数
	MapsDeferred     int      `json:"maps_deferred,omitempty"` // 本轮未到 maps 独立周期而延后的服务进程数
	FDDeferred       int      `json:"fd_deferred,omitempty"`   // 本轮未到 FD 独立周期而延后的服务进程数
	Workers          int      `json:"workers,omitempty"`       // 本轮实际使用的并发深检 worker 数
	MaxUncheckedSec  int64    `json:"max_unchecked_sec,omitempty"`
	Scope            string   `json:"scope"`
	FailReasons      []string `json:"fail_reasons,omitempty"`
}

// 采集可信度等级：没有发现异常，不代表没有异常，也可能是监控没有采集到。
const (
	HealthHealthy     = "healthy"     // 采集正常
	HealthPartial     = "partial"     // 部分采集失败/不支持记录/预算截断，检测能力略降
	HealthDegraded    = "degraded"    // 重要采集源不可用或资源压力降级
	HealthOverloaded  = "overloaded"  // 预算持续耗尽或严重资源压力下暂停深检
	HealthUnavailable = "unavailable" // 核心采集源完全不可用
)

// 单次检测结果的可信度等级：不要把"未检查"解释成"安全"。
const (
	ConfidenceComplete          = "complete"           // 完整采集：证据完整
	ConfidencePartial           = "partial"            // 部分采集：有些数据不可读/局部降级
	ConfidenceBudgetSkipped     = "budget_skipped"     // 预算跳过：本轮没有检查（时间/数量/资源压力）
	ConfidenceSourceUnavailable = "source_unavailable" // 数据源不可用：无法进行检测
	ConfidencePersistFailed     = "persist_failed"     // 事件持久化失败：发现了事件，但尚未可靠保存
)

// AgentHealth Agent 自身采集能力健康状态（随心跳上报）。
// Agent 不能只报告自己发现了多少异常，还应报告自己有没有能力发现异常：
// audit 是否仍在读取、WAL 是否仍在可靠落盘、spool 是否积压、进程快照/maps/FD 深检最近一次完成时间、资源降级持续时长。
type AgentHealth struct {
	AuditLastReadAt                 time.Time `json:"audit_last_read_at,omitempty"`
	AuditCursorOffset               int64     `json:"audit_cursor_offset,omitempty"`
	WALLastWriteAt                  time.Time `json:"wal_last_write_at,omitempty"`
	WALPending                      int       `json:"wal_pending,omitempty"`
	WALOldestWaitSec                int64     `json:"wal_oldest_wait_sec,omitempty"`
	WALIndexError                   string    `json:"wal_index_error,omitempty"`
	WALQuarantined                  int64     `json:"wal_quarantined_total,omitempty"`
	WALQuarantineFailed             int64     `json:"wal_quarantine_failed_total,omitempty"`
	SpoolPending                    int       `json:"spool_pending,omitempty"`
	SpoolHighPending                int       `json:"spool_high_pending,omitempty"`
	SpoolBytes                      int64     `json:"spool_bytes,omitempty"`
	SpoolHighBytes                  int64     `json:"spool_high_bytes,omitempty"`
	SpoolHighDropped                int64     `json:"spool_high_dropped_total,omitempty"`
	SpoolQuarantined                int64     `json:"spool_quarantined_total,omitempty"`
	SpoolQuarantineFailed           int64     `json:"spool_quarantine_failed_total,omitempty"`
	SpoolDeleteSyncFailed           int64     `json:"spool_delete_sync_failed_total,omitempty"`
	SpoolMissing                    int64     `json:"spool_missing_total,omitempty"`
	SpoolOversized                  int64     `json:"spool_oversized_total,omitempty"`
	WALMissing                      int64     `json:"wal_missing_total,omitempty"`
	WALOversized                    int64     `json:"wal_oversized_total,omitempty"`
	QuarantineAtomicMoveUnsupported int64     `json:"quarantine_atomic_move_unsupported_total,omitempty"`
	LastProcSnapshotAt              time.Time `json:"last_proc_snapshot_at,omitempty"`
	LastProcSnapshotComplete        bool      `json:"last_proc_snapshot_complete,omitempty"`
	LastMapsCheckAt                 time.Time `json:"last_maps_check_at,omitempty"`
	LastFDCheckAt                   time.Time `json:"last_fd_check_at,omitempty"`
	DegradedSince                   time.Time `json:"degraded_since,omitempty"`
	DegradedDurationSec             int64     `json:"degraded_duration_sec,omitempty"`
	// DeliveryCleanupUncertain 服务端已确认但本地删除（WAL/spool）目录 fsync 失败：
	// 不是高危事件持久化失败，而是本地清理状态不确定，重启后可能重复上报（依赖服务端幂等）。
	DeliveryCleanupUncertain bool      `json:"delivery_cleanup_uncertain,omitempty"`
	LastCleanupSyncFailedAt  time.Time `json:"last_cleanup_sync_failed_at,omitempty"`
	LastCleanupSyncSuccessAt time.Time `json:"last_cleanup_sync_success_at,omitempty"`
	// 上报批次序号状态：ok / sequence_persistence_failed（序号持久化失败时暂停新批次上报并产生完整性降级告警）。
	IncidentSeqState         string `json:"incident_seq_state,omitempty"`
	IncidentSeqInstanceID    string `json:"incident_seq_instance_id,omitempty"`
	IncidentSeqLast          uint64 `json:"incident_seq_last,omitempty"`
	IncidentSeqPersistFailed int64  `json:"incident_seq_persist_failed_total,omitempty"`
	IncidentSeqLastError     string `json:"incident_seq_last_error,omitempty"`
	// 实例身份重置：未找到序号状态文件时生成新实例，必须显式告警而非静默处理。
	IncidentSeqInstanceReset bool `json:"incident_seq_instance_reset,omitempty"`
	// 最近一次入侵节点批次状态：delivered / spooled / allocated / content_persist_failed / uncertain。
	IncidentBatchState      string `json:"incident_batch_state,omitempty"`
	IncidentBatchSeq        uint64 `json:"incident_batch_seq,omitempty"`
	IncidentBatchLastError  string `json:"incident_batch_last_error,omitempty"`
	IncidentBatchLocked     bool   `json:"incident_batch_locked,omitempty"`
	IncidentBatchLockReason string `json:"incident_batch_lock_reason,omitempty"`
	// SensitiveBaseline 敏感文件完整性基线状态；未审批初始化时明确为 uninitialized，不表示"未篡改"。
	SensitiveBaseline *SensitiveBaselineStatus `json:"sensitive_baseline,omitempty"`
	// ServiceRoles 服务角色与短期例外策略状态（版本、摘要、生效/过期例外数）。
	ServiceRoles *ServiceRoleStatus `json:"service_roles,omitempty"`
	// Self Agent 自身安全与运行状态（二进制/配置完整性、重启、状态目录、上报阻断、模块降级）。
	Self *SelfHealth `json:"self,omitempty"`
}

// SelfHealth Agent 自身安全状态。
// 边界：本地哈希基线只能发现与首次启动基线不一致，无法抵抗可同时修改二进制与状态文件的本机 root；
// 因此通过独立轻量健康通道上报服务端，由服务端保留接收时间与最后自检结果。
type SelfHealth struct {
	State                    string    `json:"state"` // healthy / degraded / integrity_changed / upload_blocked / unknown
	Reason                   string    `json:"reason,omitempty"`
	AgentInstanceID          string    `json:"agent_instance_id,omitempty"`
	ProcessStartTime         uint64    `json:"process_start_time,omitempty"`
	RestartCount             int       `json:"restart_count,omitempty"`
	LastRestartAt            time.Time `json:"last_restart_at,omitempty"`
	BinaryPath               string    `json:"binary_path,omitempty"`
	BinarySHA256             string    `json:"binary_sha256,omitempty"`
	BinaryBaselineSHA256     string    `json:"binary_baseline_sha256,omitempty"`
	BinaryState              string    `json:"binary_state,omitempty"` // first_seen / unchanged / changed / unknown
	BinaryTrustVersion       string    `json:"binary_trust_version,omitempty"`
	BinaryTrustState         string    `json:"binary_trust_state,omitempty"` // trusted / unverified / invalid / upgraded / rollback_blocked
	BinarySignatureVerified  bool      `json:"binary_signature_verified,omitempty"`
	BinaryPublisher          string    `json:"binary_publisher,omitempty"`
	BinaryTrustSource        string    `json:"binary_trust_source,omitempty"`    // release_signature / external_digest / admin_approval / unverified
	BinaryApprovalStatus     string    `json:"binary_approval_status,omitempty"` // approved / pending / unverified
	BinaryTrustInitializedAt time.Time `json:"binary_trust_initialized_at,omitempty"`
	ConfigPath               string    `json:"config_path,omitempty"`
	ConfigSHA256             string    `json:"config_sha256,omitempty"`
	ConfigBaselineSHA256     string    `json:"config_baseline_sha256,omitempty"`
	ConfigState              string    `json:"config_state,omitempty"` // none / first_seen / unchanged / changed / unknown
	ConfigVersion            int       `json:"config_version,omitempty"`
	ConfigSignature          string    `json:"config_signature,omitempty"` // not_configured / valid
	ConfigDigest             string    `json:"config_digest,omitempty"`
	StateDirState            string    `json:"state_dir_state,omitempty"` // ok / world_writable / symlink / not_writable / unknown
	UploadState              string    `json:"upload_state,omitempty"`    // ok / failing / blocked / unknown
	ConsecutivePushFailures  int       `json:"consecutive_push_failures,omitempty"`
	LastPushSuccessAt        time.Time `json:"last_push_success_at,omitempty"`
	LastPushError            string    `json:"last_push_error,omitempty"`
	DegradedModules          []string  `json:"degraded_modules,omitempty"`
	LastCheckAt              time.Time `json:"last_check_at,omitempty"`
}

// AgentHealthBeacon 独立轻量健康通道载荷（POST /api/v1/agent/health）。
// 仅携带 Agent 自身安全状态与最小采集健康摘要，体积极小，与主上报/异常/入侵链路解耦。
type AgentHealthBeacon struct {
	AgentID           string      `json:"agent_id"`
	SentAt            time.Time   `json:"sent_at"`
	Self              *SelfHealth `json:"self,omitempty"`
	CollectHealth     string      `json:"collect_health,omitempty"`
	CollectConfidence string      `json:"collect_confidence,omitempty"`
	HealthReasons     []string    `json:"health_reasons,omitempty"`
}

// ServiceRoleStatus 服务角色策略状态。
type ServiceRoleStatus struct {
	Version           string `json:"version"`
	Digest            string `json:"digest,omitempty"`
	Roles             int    `json:"roles,omitempty"`
	ActiveExceptions  int    `json:"active_exceptions,omitempty"`
	ExpiredExceptions int    `json:"expired_exceptions,omitempty"`
	Mode              string `json:"mode"` // observe_only（默认只观察，命中精确短期例外仅降级保留审计记录）
}

// SensitiveBaselineStatus 敏感文件完整性基线核验状态。
type SensitiveBaselineStatus struct {
	State           string    `json:"state"` // disabled / uninitialized / invalid / healthy / partial / mismatch
	Reason          string    `json:"reason,omitempty"`
	ApprovedBy      string    `json:"approved_by,omitempty"`
	ApprovedAt      time.Time `json:"approved_at,omitempty"`
	TrustAnchor     string    `json:"trust_anchor,omitempty"`
	Files           int       `json:"files,omitempty"`
	Checked         int       `json:"checked,omitempty"`
	AttemptedFiles  int       `json:"attempted_files,omitempty"`
	SuccessfulFiles int       `json:"successful_files,omitempty"`
	FailedFiles     int       `json:"failed_files,omitempty"`
	UnstableFiles   int       `json:"unstable_files,omitempty"`
	SkippedFiles    int       `json:"skipped_files,omitempty"`
	TotalBytes      int64     `json:"total_bytes,omitempty"`
	ElapsedMS       int64     `json:"elapsed_ms,omitempty"`
	Mismatches      []string  `json:"mismatches,omitempty"`
	Errors          []string  `json:"errors,omitempty"`
	LastCheckAt     time.Time `json:"last_check_at,omitempty"`
	LastSuccessAt   time.Time `json:"last_success_at,omitempty"`
}

// AuditHealth Audit 数据源的真实性与端到端采集健康状态。
// 不使用单一 ok 表达内核、规则、日志、读取与验证链路的全部状态。
type AuditHealth struct {
	State                  string    `json:"state"` // healthy / partial / unavailable / overloaded / tampered / unknown / disabled
	Reason                 string    `json:"reason,omitempty"`
	KernelEnabled          bool      `json:"kernel_enabled"`
	EnabledValid           bool      `json:"enabled_valid"`
	AuditdRunning          bool      `json:"auditd_running"`
	RuleSetVersion         string    `json:"rule_set_version,omitempty"` // 兼容字段，等同 RuleFileDigest
	RuleFileDigest         string    `json:"rule_file_digest,omitempty"`
	EffectiveRuleSetDigest string    `json:"effective_rule_set_digest,omitempty"`
	RuleCheckTime          time.Time `json:"rule_check_time,omitempty"`
	RuleCheckStatus        string    `json:"rule_check_status,omitempty"` // ok / partial / tampered / unknown
	RuleReadError          string    `json:"rule_read_error,omitempty"`
	RulesValid             bool      `json:"rules_valid"`
	StatusReadAt           time.Time `json:"status_read_at,omitempty"`
	StatusError            string    `json:"status_error,omitempty"`
	Architecture           string    `json:"architecture,omitempty"`
	ExpectedRules          int       `json:"expected_rules,omitempty"`
	MatchedRules           int       `json:"matched_rules,omitempty"`
	MissingRules           []string  `json:"missing_rules,omitempty"`
	ConflictingRules       []string  `json:"conflicting_rules,omitempty"`
	NeverRules             []string  `json:"never_rules,omitempty"`
	Backlog                int64     `json:"backlog,omitempty"`
	BacklogValid           bool      `json:"backlog_valid"`
	BacklogLimit           int64     `json:"backlog_limit,omitempty"`
	BacklogLimitValid      bool      `json:"backlog_limit_valid"`
	LostTotal              int64     `json:"lost_total,omitempty"`
	LostValid              bool      `json:"lost_valid"`
	LostDelta              int64     `json:"lost_delta,omitempty"`
	LogGapBytes            int64     `json:"log_gap_bytes,omitempty"`
	LastCheckAt            time.Time `json:"last_check_at,omitempty"`
	LastReadAt             time.Time `json:"last_read_at,omitempty"`
	LastEventAt            time.Time `json:"last_event_at,omitempty"`
	LastCursorAdvanceAt    time.Time `json:"last_cursor_advance_at,omitempty"`
	CursorOffset           int64     `json:"cursor_offset,omitempty"`
	ProbeState             string    `json:"probe_state,omitempty"` // disabled / not_due / passed / failed / unknown
	ProbeReason            string    `json:"probe_reason,omitempty"`
	LastProbeAt            time.Time `json:"last_probe_at,omitempty"`
}

// ClockStatus 事件时间可信度：分别表达墙上时间、单调时钟、主机时间同步状态、
// 时钟跳变与 Audit 事件时间超前，避免把不可信时间线当作准确时间线。
// State：synced（存在正向同步标记）/ unknown（无法确认同步状态）/ jump_detected（检测到墙上时间跳变）/
// future_event_time（Audit 事件时间显著超前于本机时钟）/ unavailable（单调时钟或时间源不可读）。
type ClockStatus struct {
	State              string    `json:"state"`
	Reason             string    `json:"reason,omitempty"`
	SyncSource         string    `json:"sync_source,omitempty"` // systemd-timesyncd / chrony / ntpd / none / unknown
	WallTime           time.Time `json:"wall_time,omitempty"`
	MonotonicUptimeSec float64   `json:"monotonic_uptime_sec,omitempty"`
	BootID             string    `json:"boot_id,omitempty"`
	WallDeltaMS        int64     `json:"wall_delta_ms,omitempty"`
	MonotonicDeltaMS   int64     `json:"monotonic_delta_ms,omitempty"`
	SkewMS             int64     `json:"skew_ms,omitempty"` // 墙上时间增量 - 单调时钟增量
	JumpDetected       bool      `json:"jump_detected,omitempty"`
	LastJumpAt         time.Time `json:"last_jump_at,omitempty"`
	LastSampleAt       time.Time `json:"last_sample_at,omitempty"`
	AuditEventLagSec   int64     `json:"audit_event_lag_sec,omitempty"`
	EventTimeFuture    bool      `json:"event_time_future,omitempty"`
	EventTimeSource    string    `json:"event_time_source,omitempty"` // 行为事件时间主要来源：audit_ts / agent_wall / mixed
}

// ModuleCoverage 单个检测模块的能力与覆盖情况。
// 区分已配置、系统支持、实际生效和本轮成功采集，防止把“未检查”表达成“安全”。
type ModuleCoverage struct {
	Module        string    `json:"module"`
	Configured    bool      `json:"configured"`
	Supported     bool      `json:"supported"`
	Effective     bool      `json:"effective"`
	Health        string    `json:"health"` // healthy / partial / degraded / overloaded / unavailable / disabled / unknown
	Scope         string    `json:"scope,omitempty"`
	Gaps          []string  `json:"gaps,omitempty"`
	LastSuccessAt time.Time `json:"last_success_at,omitempty"`
}

// CollectStatus 统一采集健康状态（随心跳上报）。
type CollectStatus struct {
	ProcessSource SourceStatus `json:"process_source"`
	FileSource    SourceStatus `json:"file_source"`
	NetworkSource SourceStatus `json:"network_source"`
	AuditSource   SourceStatus `json:"audit_source"`
	EBPFSource    SourceStatus `json:"ebpf_source"`
	Degraded      bool         `json:"collect_degraded"`
	Health        string       `json:"health,omitempty"`         // healthy / partial / degraded / overloaded / unavailable
	HealthReasons []string     `json:"health_reasons,omitempty"` // 具体降级/不可信原因
	// Confidence 本轮检测结果可信度：complete / partial / budget_skipped / source_unavailable / persist_failed。
	// 明确区分"完整采集 / 部分采集 / 预算跳过 / 数据源不可用 / 事件持久化失败"，不把未检查解释成安全。
	Confidence  string       `json:"confidence,omitempty"`
	AgentHealth *AgentHealth `json:"agent_health,omitempty"` // Agent 自身采集能力健康状态
	LostEvents  int64        `json:"lost_events"`
	// AuditCompleteRatio 本轮 audit 事件完整率估算（已组装事件 / (已组装事件 + 超时未完整 + 容量淘汰)），1 表示全部完整。
	AuditCompleteRatio    float64          `json:"audit_complete_ratio,omitempty"`
	AuditIncompleteEvents int64            `json:"audit_incomplete_events,omitempty"` // 等待 EOE 超时后按不完整输出的事件数
	AuditEvictedEvents    int64            `json:"audit_evicted_events,omitempty"`    // 组装缓存满被淘汰的未完成事件数
	IncidentOverflow      int              `json:"incident_overflow,omitempty"`       // 超过本地节点上限的未关闭入侵节点数（不静默删除）
	Audit                 *AuditHealth     `json:"audit,omitempty"`                   // Audit 真实性与端到端采集验证结果
	Clock                 *ClockStatus     `json:"clock,omitempty"`                   // 事件时间可信度（墙上/单调时钟/同步状态/跳变/未来事件时间）
	Coverage              []ModuleCoverage `json:"coverage,omitempty"`                // 各检测模块能力/覆盖报告
	Perf                  *PerfStatus      `json:"perf,omitempty"`                    // Agent 自身性能与资源预算状态
	LastSuccess           time.Time        `json:"last_success_time"`
}

// DegradedNow 判断当前是否处于"采集不完整、无法判断"状态。
// 进程采集不可用属于核心降级；文件/网络源（auditd）不可用是能力缺口，单独展示，不阻断事件级判断。
// partial（局部不支持/预算截断）保留原判定能力，不把节点误转 Unknown。
func (c CollectStatus) DegradedNow() bool {
	if c.Degraded {
		return true
	}
	if c.Health == HealthOverloaded || c.Health == HealthUnavailable {
		return true
	}
	return c.ProcessSource.State == "unavailable" || c.ProcessSource.State == "degraded"
}

// StateChange 状态变化记录。
type StateChange struct {
	State  string    `json:"state"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

// IntrusionNode 入侵节点：一次具体入侵事件（Incident）。
type IntrusionNode struct {
	IncidentID     string `json:"incident_id"`
	CorrelationKey string `json:"correlation_key"`
	// CorrelationConfidence 关联置信度：strong（完整 ProcessKey 命中）/ weak（不完整身份的链窗口重叠）/
	// time_only（无身份证据，仅同关联键时间窗）。用于避免把弱关联展示为已确认的同一入侵链。
	CorrelationConfidence string          `json:"correlation_confidence,omitempty"`
	Fingerprint           string          `json:"fingerprint,omitempty"`
	AgentID               string          `json:"agent_id"`
	Hostname              string          `json:"hostname,omitempty"`
	Container             *ContainerRef   `json:"container,omitempty"`
	State                 string          `json:"state"` // open / ongoing / quiet / unknown / closed
	Severity              Severity        `json:"severity"`
	Score                 int             `json:"score"`
	EntryRule             string          `json:"entry_rule"`
	EntryTitle            string          `json:"entry_title"`
	ServiceProc           *ProcRef        `json:"service_proc,omitempty"`
	EntryProc             *ProcRef        `json:"entry_proc,omitempty"`
	FirstSeen             time.Time       `json:"first_seen"`
	LastSeen              time.Time       `json:"last_seen"`
	Count                 int             `json:"count"`
	Chain                 []ProcNode      `json:"chain,omitempty"`
	Signals               []BehaviorEvent `json:"signals,omitempty"`
	Network               []NetEvent      `json:"network,omitempty"`
	Files                 []FileEvent     `json:"files,omitempty"`
	Evidence              []Evidence      `json:"evidence,omitempty"`
	DataComplete          bool            `json:"data_complete"`
	StateReason           string          `json:"state_reason,omitempty"`
	ClosedBy              string          `json:"closed_by,omitempty"`
	ClosedAt              time.Time       `json:"closed_at,omitempty"`
	StateHistory          []StateChange   `json:"state_history,omitempty"`
}

// IncidentReport Agent 上报的入侵节点增量（POST /api/v1/agent/incident）。
type IncidentReport struct {
	AgentID string          `json:"agent_id"`
	SentAt  time.Time       `json:"sent_at"`
	Nodes   []IntrusionNode `json:"nodes"`
	// AgentInstanceID 标识 Agent 进程启动实例（每次启动生成新值），用于区分重启前后的序号空间。
	AgentInstanceID string `json:"agent_instance_id,omitempty"`
	// BatchSeq 是 Agent 侧上报批次序号（进程内自增，重启后从 1 开始，需配合 AgentInstanceID 使用）。
	// 它与服务端分配的 EventCommitSeq 无关，不得混为一谈；旧 Agent 可不上报（缺省 0）。
	BatchSeq uint64 `json:"batch_seq,omitempty"`
	// LastConfirmedBatchSeq Agent 视角下服务端最后确认的批次序号（可选，用于对账）。
	LastConfirmedBatchSeq uint64 `json:"last_confirmed_batch_seq,omitempty"`
}

// Incident 状态常量。
const (
	StateOpen    = "open"
	StateOngoing = "ongoing"
	StateQuiet   = "quiet"
	StateUnknown = "unknown"
	StateClosed  = "closed"
)
