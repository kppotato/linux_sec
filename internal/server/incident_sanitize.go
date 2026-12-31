package server

import (
	"encoding/json"
	"unicode/utf8"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 服务端对 Agent 上报的入侵节点做体积上限裁剪：防止异常/恶意上报（或超长命令行、海量证据）
// 撑爆服务端存储与 Web 展示。所有上限均为防御性硬上限，正常事件远小于该值。
const (
	incidentMaxNodesPerReport = 100  // 单次上报最多处理的节点数（保留最新）
	incidentMaxSignals        = 200  // 单节点信号上限
	incidentMaxChain          = 16   // 单条进程链节点上限
	incidentMaxNetwork        = 50   // 单节点网络事件上限
	incidentMaxFiles          = 100  // 单节点文件事件上限
	incidentMaxEvidence       = 100  // 单节点证据条数上限
	incidentMaxStateHistory   = 100  // 单节点状态历史上限
	incidentMaxShortBytes     = 256  // ID / 规则 / 状态等标识字段
	incidentMaxTitleBytes     = 512  // 标题
	incidentMaxTargetBytes    = 1024 // 目标
	incidentMaxCmdlineBytes   = 2048 // 命令行 / 路径 / exe
	incidentMaxDetailBytes    = 4096 // 详情 / 建议 / 证据值
	// incidentMaxNodeEvidenceSize 单个入侵节点（信号+网络+文件+证据+状态历史）序列化后的总体积上限。
	incidentMaxNodeEvidenceSize = 64 << 10
)

// truncateBytes 按字节上限截断字符串，保证不切断 UTF-8 字符并以 "..." 结尾。
func truncateBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return ""
	}
	cut := max - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func sanitizeContainer(c *model.ContainerRef) *model.ContainerRef {
	if c == nil {
		return nil
	}
	c.ID = truncateBytes(c.ID, incidentMaxShortBytes)
	c.ShortID = truncateBytes(c.ShortID, 64)
	c.Name = truncateBytes(c.Name, incidentMaxShortBytes)
	c.Runtime = truncateBytes(c.Runtime, 64)
	c.Pod = truncateBytes(c.Pod, incidentMaxShortBytes)
	c.Image = truncateBytes(c.Image, incidentMaxTitleBytes)
	c.Key = truncateBytes(c.Key, incidentMaxShortBytes)
	c.InstanceKey = truncateBytes(c.InstanceKey, incidentMaxShortBytes)
	return c
}

func sanitizeProcRef(p *model.ProcRef) {
	if p == nil {
		return
	}
	p.Comm = truncateBytes(p.Comm, 128)
	p.Exe = truncateBytes(p.Exe, incidentMaxCmdlineBytes)
	p.Cmdline = truncateBytes(p.Cmdline, incidentMaxCmdlineBytes)
	p.Cwd = truncateBytes(p.Cwd, incidentMaxCmdlineBytes)
	p.Key.HostID = truncateBytes(p.Key.HostID, incidentMaxShortBytes)
}

func sanitizeProcNode(p *model.ProcNode) {
	p.Comm = truncateBytes(p.Comm, 128)
	p.Exe = truncateBytes(p.Exe, incidentMaxCmdlineBytes)
	p.Cmdline = truncateBytes(p.Cmdline, incidentMaxCmdlineBytes)
}

func sanitizeEvidence(e *model.Evidence) {
	e.Kind = truncateBytes(e.Kind, 64)
	e.Value = truncateBytes(e.Value, incidentMaxDetailBytes)
}

func sanitizeNetEvent(e *model.NetEvent) {
	e.EventID = truncateBytes(e.EventID, 128)
	e.Exe = truncateBytes(e.Exe, incidentMaxCmdlineBytes)
	e.Comm = truncateBytes(e.Comm, 128)
	e.Proto = truncateBytes(e.Proto, 16)
	e.LocalIP = truncateBytes(e.LocalIP, 64)
	e.RemoteIP = truncateBytes(e.RemoteIP, 64)
	e.Direction = truncateBytes(e.Direction, 32)
	e.State = truncateBytes(e.State, 32)
	e.Source = truncateBytes(e.Source, 32)
	e.Proc.HostID = truncateBytes(e.Proc.HostID, incidentMaxShortBytes)
	if e.Container != nil {
		e.Container = sanitizeContainer(e.Container)
	}
}

func sanitizeFileEvent(e *model.FileEvent) {
	e.EventID = truncateBytes(e.EventID, 128)
	e.Exe = truncateBytes(e.Exe, incidentMaxCmdlineBytes)
	e.Comm = truncateBytes(e.Comm, 128)
	e.Path = truncateBytes(e.Path, incidentMaxCmdlineBytes)
	e.OldPath = truncateBytes(e.OldPath, incidentMaxCmdlineBytes)
	e.Operation = truncateBytes(e.Operation, 32)
	e.Source = truncateBytes(e.Source, 32)
	e.Proc.HostID = truncateBytes(e.Proc.HostID, incidentMaxShortBytes)
	if e.Container != nil {
		e.Container = sanitizeContainer(e.Container)
	}
}

func sanitizeSignal(s *model.BehaviorEvent) {
	s.EventID = truncateBytes(s.EventID, 128)
	s.Rule = truncateBytes(s.Rule, 64)
	s.Pattern = truncateBytes(s.Pattern, 128)
	s.Kind = truncateBytes(s.Kind, 32)
	s.Title = truncateBytes(s.Title, incidentMaxTitleBytes)
	s.Target = truncateBytes(s.Target, incidentMaxTargetBytes)
	s.Detail = truncateBytes(s.Detail, incidentMaxDetailBytes)
	s.Advice = truncateBytes(s.Advice, incidentMaxDetailBytes)
	s.MITRE = truncateBytes(s.MITRE, 128)
	s.Comm = truncateBytes(s.Comm, 128)
	s.Source = truncateBytes(s.Source, 32)
	if s.Proc != nil {
		s.Proc.HostID = truncateBytes(s.Proc.HostID, incidentMaxShortBytes)
	}
	if s.Container != nil {
		s.Container = sanitizeContainer(s.Container)
	}
	if len(s.Chain) > incidentMaxChain {
		s.Chain = s.Chain[len(s.Chain)-incidentMaxChain:]
	}
	for i := range s.Chain {
		sanitizeProcNode(&s.Chain[i])
	}
	if len(s.Network) > incidentMaxNetwork {
		s.Network = s.Network[len(s.Network)-incidentMaxNetwork:]
	}
	for i := range s.Network {
		sanitizeNetEvent(&s.Network[i])
	}
	if len(s.Files) > incidentMaxFiles {
		s.Files = s.Files[len(s.Files)-incidentMaxFiles:]
	}
	for i := range s.Files {
		sanitizeFileEvent(&s.Files[i])
	}
	if len(s.Evidence) > incidentMaxEvidence {
		s.Evidence = s.Evidence[len(s.Evidence)-incidentMaxEvidence:]
	}
	for i := range s.Evidence {
		sanitizeEvidence(&s.Evidence[i])
	}
}

func incidentSize(n *model.IntrusionNode) int {
	data, err := json.Marshal(n)
	if err != nil {
		return 0
	}
	return len(data)
}

// sanitizeIncident 对单个入侵节点做字段长度与条数上限裁剪，并控制整体证据体积。
// 正常上报不受影响；只有超过硬上限的字段/条目会被截断或丢弃最旧部分。
func sanitizeIncident(n *model.IntrusionNode) {
	if n == nil {
		return
	}
	n.IncidentID = truncateBytes(n.IncidentID, incidentMaxShortBytes)
	n.CorrelationKey = truncateBytes(n.CorrelationKey, incidentMaxShortBytes)
	n.CorrelationConfidence = truncateBytes(n.CorrelationConfidence, 32)
	n.Fingerprint = truncateBytes(n.Fingerprint, incidentMaxShortBytes)
	n.AgentID = truncateBytes(n.AgentID, incidentMaxShortBytes)
	n.Hostname = truncateBytes(n.Hostname, incidentMaxShortBytes)
	n.State = truncateBytes(n.State, 32)
	n.EntryRule = truncateBytes(n.EntryRule, 64)
	n.EntryTitle = truncateBytes(n.EntryTitle, incidentMaxTitleBytes)
	n.StateReason = truncateBytes(n.StateReason, incidentMaxTargetBytes)
	n.ClosedBy = truncateBytes(n.ClosedBy, incidentMaxShortBytes)
	n.Container = sanitizeContainer(n.Container)
	sanitizeProcRef(n.ServiceProc)
	sanitizeProcRef(n.EntryProc)

	if len(n.Chain) > incidentMaxChain {
		n.Chain = n.Chain[len(n.Chain)-incidentMaxChain:]
	}
	for i := range n.Chain {
		sanitizeProcNode(&n.Chain[i])
	}
	if len(n.Signals) > incidentMaxSignals {
		n.Signals = n.Signals[len(n.Signals)-incidentMaxSignals:]
	}
	for i := range n.Signals {
		sanitizeSignal(&n.Signals[i])
	}
	if len(n.Network) > incidentMaxNetwork {
		n.Network = n.Network[len(n.Network)-incidentMaxNetwork:]
	}
	for i := range n.Network {
		sanitizeNetEvent(&n.Network[i])
	}
	if len(n.Files) > incidentMaxFiles {
		n.Files = n.Files[len(n.Files)-incidentMaxFiles:]
	}
	for i := range n.Files {
		sanitizeFileEvent(&n.Files[i])
	}
	if len(n.Evidence) > incidentMaxEvidence {
		n.Evidence = n.Evidence[len(n.Evidence)-incidentMaxEvidence:]
	}
	for i := range n.Evidence {
		sanitizeEvidence(&n.Evidence[i])
	}
	if len(n.StateHistory) > incidentMaxStateHistory {
		n.StateHistory = n.StateHistory[len(n.StateHistory)-incidentMaxStateHistory:]
	}
	for i := range n.StateHistory {
		n.StateHistory[i].State = truncateBytes(n.StateHistory[i].State, 32)
		n.StateHistory[i].Reason = truncateBytes(n.StateHistory[i].Reason, incidentMaxTargetBytes)
	}

	capIncidentSize(n)
}

// capIncidentSize 在总证据体积超限时优先保留最新信号与最新证据，从最旧部分开始裁剪。
func capIncidentSize(n *model.IntrusionNode) {
	if incidentSize(n) <= incidentMaxNodeEvidenceSize {
		return
	}
	for len(n.Signals) > 1 && incidentSize(n) > incidentMaxNodeEvidenceSize {
		n.Signals = n.Signals[1:]
	}
	for len(n.Files) > 0 && incidentSize(n) > incidentMaxNodeEvidenceSize {
		n.Files = n.Files[1:]
	}
	for len(n.Network) > 0 && incidentSize(n) > incidentMaxNodeEvidenceSize {
		n.Network = n.Network[1:]
	}
	for len(n.Evidence) > 0 && incidentSize(n) > incidentMaxNodeEvidenceSize {
		n.Evidence = n.Evidence[1:]
	}
	for len(n.StateHistory) > 1 && incidentSize(n) > incidentMaxNodeEvidenceSize {
		n.StateHistory = n.StateHistory[1:]
	}
	// 最后兜底：单条信号自身携带的大量文件/网络/进程链导致仍超限时，裁剪保留信号的附属证据。
	for i := range n.Signals {
		if incidentSize(n) <= incidentMaxNodeEvidenceSize {
			break
		}
		s := &n.Signals[i]
		s.Detail = truncateBytes(s.Detail, 512)
		s.Advice = ""
		s.Files = nil
		s.Network = nil
		s.Evidence = nil
		s.Chain = nil
	}
}
