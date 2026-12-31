package model

import "time"

// RuntimeInfo 描述被检对象是容器 / 虚拟机 / 物理机。
type RuntimeInfo struct {
	Type             string `json:"type"`                        // container / vm / physical / unknown
	Virt             string `json:"virt,omitempty"`              // docker / containerd / kvm / vmware / hyperv ...
	ContainerID      string `json:"container_id,omitempty"`      // 容器 ID（短）
	ContainerRuntime string `json:"container_runtime,omitempty"` // docker / containerd / cri-o / podman / lxc / kubernetes
	Kubernetes       bool   `json:"kubernetes,omitempty"`
	Privileged       bool   `json:"privileged,omitempty"`
	Namespace        string `json:"namespace,omitempty"` // K8s namespace
	Pod              string `json:"pod,omitempty"`       // K8s pod
}

// SystemInfo 主机基础指标，供服务端展示与趋势对比。
type SystemInfo struct {
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os,omitempty"`
	Kernel       string   `json:"kernel,omitempty"`
	Arch         string   `json:"arch,omitempty"`
	CPUCount     int      `json:"cpu_count,omitempty"`
	MemTotalMB   int64    `json:"mem_total_mb,omitempty"`
	MemUsedMB    int64    `json:"mem_used_mb,omitempty"`
	Load1        float64  `json:"load1,omitempty"`
	UptimeSec    int64    `json:"uptime_sec,omitempty"`
	IPs          []string `json:"ips,omitempty"`
	DiskTotalGB  float64  `json:"disk_total_gb,omitempty"`
	DiskUsedGB   float64  `json:"disk_used_gb,omitempty"`
	MachineID    string   `json:"machine_id,omitempty"`
	BootTime     string   `json:"boot_time,omitempty"`
	AgentVersion string   `json:"agent_version,omitempty"`
	// Roles 服务角色，如 database:tidb、database:mysql、web:nginx。
	Roles []string `json:"roles,omitempty"`
}

// AgentInfo 服务端保存的 Agent 档案。
type AgentInfo struct {
	ID               string      `json:"id"`
	Hostname         string      `json:"hostname"`
	Runtime          RuntimeInfo `json:"runtime"`
	System           SystemInfo  `json:"system"`
	Tags             []string    `json:"tags,omitempty"`
	FirstSeen        time.Time   `json:"first_seen"`
	LastSeen         time.Time   `json:"last_seen"`
	ServerReceivedAt time.Time   `json:"server_received_at,omitempty"` // 服务端接收时间，独立于 Agent 本机时钟
	MachineID        string      `json:"machine_id,omitempty"`         // 首次绑定的主机身份
	LastReportID     string      `json:"last_report_id,omitempty"`
	LastReportAt     time.Time   `json:"last_report_at,omitempty"`
	LastScore        int         `json:"last_score"`
	LastGrade        string      `json:"last_grade,omitempty"`
	LastSummary      Summary     `json:"last_summary"`
	ReportCount      int         `json:"report_count"`
	Online           bool        `json:"online"`
	// Containers 宿主机上发现的容器清单（由宿主机 Agent 采集，容器内无需装 Agent）。
	Containers []ContainerInfo `json:"containers,omitempty"`
	// Events 最近一次上报携带的行为事件（进程树差分/父子链异常，仅异常才上报）。
	Events []BehaviorEvent `json:"events,omitempty"`
}

// ProcNode 进程树上的一个节点（用于攻击链溯源展示）。
type ProcNode struct {
	PID       int    `json:"pid"`
	PPID      int    `json:"ppid,omitempty"`
	Comm      string `json:"comm"`
	Cmdline   string `json:"cmdline,omitempty"`
	Exe       string `json:"exe,omitempty"`
	UID       int    `json:"uid"`
	StartTime uint64 `json:"start_time,omitempty"` // /proc/<pid>/stat 第 22 字段；0 表示未能确认身份
}

// BehaviorEvent 行为监控事件：由进程树父子链规则、新进程差分规则、文件/网络/服务自身行为规则产生，
// 只在命中异常规则时生成并随报告上报。
type BehaviorEvent struct {
	EventID   string        `json:"event_id,omitempty"`
	Time      time.Time     `json:"time"`
	Rule      string        `json:"rule"` // BEH-001 ...
	Pattern   string        `json:"pattern,omitempty"`
	Kind      string        `json:"kind,omitempty"` // entry / behavior / self / file / net / health
	Severity  Severity      `json:"severity"`
	BaseScore int           `json:"base_score,omitempty"`
	Score     int           `json:"score,omitempty"`
	Title     string        `json:"title"`
	Target    string        `json:"target"`
	Detail    string        `json:"detail,omitempty"`
	Advice    string        `json:"advice,omitempty"`
	MITRE     string        `json:"mitre,omitempty"`
	Chain     []ProcNode    `json:"chain,omitempty"` // 从根进程到事件进程
	Container *ContainerRef `json:"container,omitempty"`
	Proc      *ProcessKey   `json:"proc,omitempty"`
	Comm      string        `json:"comm,omitempty"`
	Network   []NetEvent    `json:"network,omitempty"`
	Files     []FileEvent   `json:"files,omitempty"`
	Evidence  []Evidence    `json:"evidence,omitempty"`
	Source    string        `json:"source,omitempty"`
	// TimeSource 事件时间基准：audit_ts（audit 记录时间戳）/ agent_wall（Agent 采集时本机墙上时间）/
	// agent_monotonic（由单调时钟推导的 Agent 时间）；用于与服务端接收时间区分，不混为同一时间来源。
	TimeSource string `json:"time_source,omitempty"`
	// Completeness 证据完整性（来自 auditd 组装状态）：complete / unverified / expired；
	// 非 complete 表示事件可能缺少部分记录，需按低置信度/部分证据看待。
	Completeness string `json:"completeness,omitempty"`
}

// MountInfo 容器挂载点信息（宿主机侧视角）。
type MountInfo struct {
	Source   string `json:"source,omitempty"` // 宿主机源路径 / 设备
	Dest     string `json:"dest"`             // 容器内挂载点
	FSType   string `json:"fstype,omitempty"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// ConnInfo 容器网络连接（从宿主机读取容器网络命名空间的 socket 表得到）。
type ConnInfo struct {
	Proto      string `json:"proto"` // tcp / tcp6 / udp / udp6
	LocalIP    string `json:"local_ip"`
	LocalPort  int    `json:"local_port"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	State      string `json:"state"` // LISTEN / ESTABLISHED / SYN_SENT / UDP
	PID        int    `json:"pid,omitempty"`
	Process    string `json:"process,omitempty"`
}

// ContainerInfo 宿主机上发现的容器（无需容器内安装 Agent，由宿主机 Agent 从 /proc + 运行时接口识别）。
type ContainerInfo struct {
	ID          string      `json:"id"`
	ShortID     string      `json:"short_id"`
	Name        string      `json:"name"`
	Runtime     string      `json:"runtime"` // docker / containerd / cri-o / podman
	Kubernetes  bool        `json:"kubernetes,omitempty"`
	Namespace   string      `json:"namespace,omitempty"`
	Pod         string      `json:"pod,omitempty"`
	Image       string      `json:"image,omitempty"`
	InitPID     int         `json:"init_pid"`
	PIDs        []int       `json:"pids,omitempty"`
	Hostname    string      `json:"hostname,omitempty"`
	User        string      `json:"user,omitempty"`
	Running     bool        `json:"running"`
	StartedAt   string      `json:"started_at,omitempty"`
	Privileged  bool        `json:"privileged,omitempty"`
	HostNetwork bool        `json:"host_network,omitempty"`
	HostPID     bool        `json:"host_pid,omitempty"`
	HostIPC     bool        `json:"host_ipc,omitempty"`
	CapEff      string      `json:"cap_eff,omitempty"`
	Ports       []int       `json:"ports,omitempty"`
	Connections []ConnInfo  `json:"connections,omitempty"`
	Mounts      []MountInfo `json:"mounts,omitempty"`
	EnvKeys     []string    `json:"env_keys,omitempty"` // 仅记录敏感环境变量名，不保存值
	MemUsedMB   int64       `json:"mem_used_mb,omitempty"`
	MemLimitMB  int64       `json:"mem_limit_mb,omitempty"`
	CPUUsageSec float64     `json:"cpu_usage_sec,omitempty"`
	Source      string      `json:"source,omitempty"` // proc / docker-api
}

// AgentReport Agent 上报的完整载荷。
type AgentReport struct {
	ReportID   string          `json:"report_id"`
	AgentID    string          `json:"agent_id"`
	SentAt     time.Time       `json:"sent_at"`
	Trigger    string          `json:"trigger"` // schedule / manual / startup / retry
	Tags       []string        `json:"tags,omitempty"`
	Runtime    RuntimeInfo     `json:"runtime"`
	System     SystemInfo      `json:"system"`
	Containers []ContainerInfo `json:"containers,omitempty"`
	// Events 自上次上报以来捕获的行为异常事件（仅异常事件，正常主机为空）。
	Events []BehaviorEvent `json:"events,omitempty"`
	// ProcCount 进程树监控最近一轮快照的进程数。
	ProcCount int `json:"proc_count,omitempty"`
	// CollectStatus 本轮采集健康状态（各采集源状态、降级、丢失事件数）。
	CollectStatus *CollectStatus `json:"collect_status,omitempty"`
	// ActiveIncidents / UnknownIncidents 本轮入侵节点统计。
	ActiveIncidents  int     `json:"active_incidents,omitempty"`
	UnknownIncidents int     `json:"unknown_incidents,omitempty"`
	Report           *Report `json:"report"`
}

// ReportIndex 报告索引（列表页用，不加载完整发现项）。
type ReportIndex struct {
	ReportID   string    `json:"report_id"`
	AgentID    string    `json:"agent_id"`
	SentAt     time.Time `json:"sent_at"`
	Trigger    string    `json:"trigger,omitempty"`
	Score      int       `json:"score"`
	Grade      string    `json:"grade"`
	Summary    Summary   `json:"summary"`
	DurationMs int64     `json:"duration_ms,omitempty"`
}

// Overview 服务端总览接口返回。
type Overview struct {
	AgentsTotal  int             `json:"agents_total"`
	Online       int             `json:"online"`
	Offline      int             `json:"offline"`
	AvgScore     float64         `json:"avg_score"`
	Summary      Summary         `json:"summary"`
	RuntimeCount map[string]int  `json:"runtime_count"`
	CheckHits    map[string]int  `json:"check_hits"`
	Recent       []RecentFinding `json:"recent"`
	Agents       []AgentInfo     `json:"agents"`
	GeneratedAt  time.Time       `json:"generated_at"`
	// ContainersTotal 纳管主机上发现的容器总数。
	ContainersTotal int `json:"containers_total"`
	// EventsTotal 各主机最近一次上报携带的行为事件总数。
	EventsTotal int `json:"events_total"`
}

// RecentFinding 跨主机的重点发现项。
type RecentFinding struct {
	AgentID  string    `json:"agent_id"`
	Hostname string    `json:"hostname"`
	Runtime  string    `json:"runtime"`
	ReportID string    `json:"report_id"`
	Finding  Finding   `json:"finding"`
	SeenAt   time.Time `json:"seen_at"`
}
