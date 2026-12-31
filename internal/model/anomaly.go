package model

import "time"

// AnomalyEvent Agent 端本地判定产生的异常事件（幂等，随异常上报接口发送）。
// Action: open（新异常或恢复后再次出现）/ resolve（连续多轮未再检出，标记恢复）。
type AnomalyEvent struct {
	EventID string `json:"event_id"`
	// SourceEventID 对应原始行为事件 ID（用于服务端确认后 ACK WAL 高危事件）。
	SourceEventID  string        `json:"source_event_id,omitempty"`
	Fingerprint    string        `json:"fingerprint"`
	Action         string        `json:"action"` // open / resolve
	Rule           string        `json:"rule"`   // BEH-001 或检查项发现编号，如 ACC-001
	Check          string        `json:"check,omitempty"`
	Kind           string        `json:"kind,omitempty"` // finding / behavior
	IncidentID     string        `json:"incident_id,omitempty"`
	CorrelationKey string        `json:"correlation_key,omitempty"`
	Severity       Severity      `json:"severity"`
	Title          string        `json:"title"`
	Target         string        `json:"target,omitempty"`
	Detail         string        `json:"detail,omitempty"`
	Advice         string        `json:"advice,omitempty"`
	MITRE          string        `json:"mitre,omitempty"`
	Chain          []ProcNode    `json:"chain,omitempty"`
	Container      *ContainerRef `json:"container,omitempty"`
	Score          int           `json:"score,omitempty"`
	FirstSeen      time.Time     `json:"first_seen"`
	LastSeen       time.Time     `json:"last_seen"`
	Count          int           `json:"count,omitempty"`
}

// AnomalyReport 异常上报载荷（POST /api/v1/agent/anomaly）。
type AnomalyReport struct {
	AgentID   string          `json:"agent_id"`
	SentAt    time.Time       `json:"sent_at"`
	Events    []AnomalyEvent  `json:"events"`
	Incidents []IntrusionNode `json:"incidents,omitempty"`
}

// Heartbeat 轻量心跳（POST /api/v1/agent/heartbeat）：只更新在线状态与主机摘要，
// 不携带异常历史；正常主机每周期只发这一条。
type Heartbeat struct {
	AgentID          string         `json:"agent_id"`
	SentAt           time.Time      `json:"sent_at"`
	Hostname         string         `json:"hostname"`
	AgentVersion     string         `json:"agent_version,omitempty"`
	Tags             []string       `json:"tags,omitempty"`
	Runtime          RuntimeInfo    `json:"runtime"`
	System           SystemInfo     `json:"system"`
	Score            int            `json:"score"`
	Grade            string         `json:"grade,omitempty"`
	Summary          Summary        `json:"summary"`
	ActiveAnomalies  int            `json:"active_anomalies"`
	ActiveIncidents  int            `json:"active_incidents,omitempty"`
	UnknownIncidents int            `json:"unknown_incidents,omitempty"`
	CollectStatus    *CollectStatus `json:"collect_status,omitempty"`
	Trigger          string         `json:"trigger,omitempty"`
}

// AnomalyRecord 服务端保存的异常记录。
type AnomalyRecord struct {
	EventID        string        `json:"event_id"`
	Fingerprint    string        `json:"fingerprint"`
	IncidentID     string        `json:"incident_id,omitempty"`
	CorrelationKey string        `json:"correlation_key,omitempty"`
	AgentID        string        `json:"agent_id"`
	Hostname       string        `json:"hostname,omitempty"`
	Status         string        `json:"status"`          // active / resolved
	State          string        `json:"state,omitempty"` // open / ongoing / quiet / unknown / closed
	Kind           string        `json:"kind,omitempty"`  // finding / behavior
	Rule           string        `json:"rule"`
	Check          string        `json:"check,omitempty"`
	Severity       Severity      `json:"severity"`
	Score          int           `json:"score,omitempty"`
	Title          string        `json:"title"`
	Target         string        `json:"target,omitempty"`
	Detail         string        `json:"detail,omitempty"`
	Advice         string        `json:"advice,omitempty"`
	MITRE          string        `json:"mitre,omitempty"`
	Chain          []ProcNode    `json:"chain,omitempty"`
	Container      *ContainerRef `json:"container,omitempty"`
	FirstSeen      time.Time     `json:"first_seen"`
	LastSeen       time.Time     `json:"last_seen"`
	ResolvedAt     time.Time     `json:"resolved_at,omitempty"`
	Count          int           `json:"count,omitempty"`
	Compromised    bool          `json:"compromised,omitempty"` // 是否属于“疑似被控制”信号
}

// HostState 服务端保存的主机状态（每台一个文件，心跳/异常上报时更新）。
type HostState struct {
	ID           string      `json:"id"`
	Hostname     string      `json:"hostname"`
	AgentVersion string      `json:"agent_version,omitempty"`
	Tags         []string    `json:"tags,omitempty"`
	Runtime      RuntimeInfo `json:"runtime"`
	System       SystemInfo  `json:"system"`
	Score        int         `json:"score"`
	Grade        string      `json:"grade,omitempty"`
	Summary      Summary     `json:"summary"`
	FirstSeen    time.Time   `json:"first_seen"`
	LastSeen     time.Time   `json:"last_seen"`
	// ServerReceivedAt 服务端实际接收最近一次上报的时间；与 Agent SentAt（依赖 Agent 本机时钟）分离。
	ServerReceivedAt time.Time `json:"server_received_at,omitempty"`
	// ClockSkewSec 服务端接收时间与 Agent SentAt 的差值（秒）；正数表示 Agent 时钟落后于服务端。
	ClockSkewSec             int64          `json:"clock_skew_sec,omitempty"`
	Online                   bool           `json:"online"`
	ActiveAnomalies          int            `json:"active_anomalies"`
	ResolvedAnomalies        int            `json:"resolved_anomalies"`
	CriticalAnomalies        int            `json:"critical_anomalies,omitempty"`
	ActiveIncidents          int            `json:"active_incidents,omitempty"` // 服务端 incident Store 权威统计
	UnknownIncidents         int            `json:"unknown_incidents,omitempty"`
	ReportedActiveIncidents  int            `json:"reported_active_incidents,omitempty"` // 最近心跳中的 Agent 参考值
	ReportedUnknownIncidents int            `json:"reported_unknown_incidents,omitempty"`
	IncidentSnapshotVersion  uint64         `json:"incident_snapshot_version,omitempty"` // 与 incident 快照提交记录核对
	HostSnapshotVersion      uint64         `json:"host_snapshot_version,omitempty"`     // 与 incident 快照配对的主机快照版本
	MachineID                string         `json:"machine_id,omitempty"`                // 首次绑定的主机身份（/etc/machine-id）
	IdentityState            string         `json:"identity_state,omitempty"`            // bound / unbound / mismatch
	CollectDegraded          bool           `json:"collect_degraded,omitempty"`
	CollectStatus            *CollectStatus `json:"collect_status,omitempty"`
	SelfHealth               *SelfHealth    `json:"self_health,omitempty"`
	LastSelfHealthAt         time.Time      `json:"last_self_health_at,omitempty"`
	Compromised              bool           `json:"compromised"`
	CompromiseReasons        []string       `json:"compromise_reasons,omitempty"`
}

// AnomalyOverview 服务端总览（异常优先视图）。
type AnomalyOverview struct {
	HostsTotal        int             `json:"hosts_total"`
	HostsOnline       int             `json:"hosts_online"`
	HostsOffline      int             `json:"hosts_offline"`
	HostsCompromised  int             `json:"hosts_compromised"`
	HostsAtRisk       int             `json:"hosts_at_risk"` // 存在活动异常的主机数
	HostsDegraded     int             `json:"hosts_degraded,omitempty"`
	ActiveAnomalies   int             `json:"active_anomalies"`
	ResolvedAnomalies int             `json:"resolved_anomalies"`
	ActiveIncidents   int             `json:"active_incidents,omitempty"`
	SeverityCounts    map[string]int  `json:"severity_counts"`
	Hosts             []HostState     `json:"hosts"`
	Active            []AnomalyRecord `json:"active"`
	GeneratedAt       time.Time       `json:"generated_at"`
}
