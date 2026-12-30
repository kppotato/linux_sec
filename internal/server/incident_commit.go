package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// incidentCommitRecord is the durable commit point for the incident/host snapshot pair.
// EventCommitSeq is a server-assigned monotonic sequence; IncidentReport currently has no
// client sequence field, so it must not be interpreted as an Agent-provided sequence.
type incidentCommitRecord struct {
	AgentID                 string `json:"agent_id"`
	EventCommitSeq          uint64 `json:"event_commit_seq"`
	IncidentSnapshotVersion uint64 `json:"incident_snapshot_version"`
	HostSnapshotVersion     uint64 `json:"host_snapshot_version"`
	IncidentSnapshotSHA256  string `json:"incident_snapshot_sha256,omitempty"`
	// AgentSeq 记录 Agent 侧批次序号与完整性状态；与 EventCommitSeq（服务端提交序号）严格区分。
	AgentSeq *incidentAgentSequence `json:"agent_seq,omitempty"`
	Pending  *incidentCommitPending `json:"pending,omitempty"`
}

// agentSeqRange 表示闭区间 [From, To] 的批次序号区间。
type agentSeqRange struct {
	From uint64 `json:"from"`
	To   uint64 `json:"to"`
}

// agentInstanceSeqState 记录单个 Agent 启动实例的批次完整性状态。
// 多个未完成实例可以并存：历史实例的迟到批次只更新自己的状态，不会覆盖当前实例的完整性状态。
type agentInstanceSeqState struct {
	InstanceID        string          `json:"instance_id"`
	HighestContiguous uint64          `json:"highest_contiguous_agent_batch_seq"`
	LastConfirmed     uint64          `json:"last_confirmed_agent_batch_seq"`
	Confirmed         []agentSeqRange `json:"confirmed_ranges,omitempty"`
	Missing           []agentSeqRange `json:"missing_ranges,omitempty"`
	GapCount          uint64          `json:"gap_count,omitempty"`
	FirstSeenAt       time.Time       `json:"first_seen_at,omitempty"`
	LastSeenAt        time.Time       `json:"last_seen_at,omitempty"`
	// TrackingDegraded 表示该实例的区间/缺口跟踪已因上限触发降级：
	// 完整性核对不再保证精确（可能有区间被聚合或未单独记录），但不会静默发生，
	// 每次降级/超限都计入计数并生成 [server][INTEGRITY] 日志与安全审计记录。
	TrackingDegraded       bool      `json:"tracking_degraded,omitempty"`
	TrackingDegradedReason string    `json:"tracking_degraded_reason,omitempty"`
	TrackingDegradedAt     time.Time `json:"tracking_degraded_at,omitempty"`
	TrackingDegradedEvents uint64    `json:"tracking_degraded_events,omitempty"`
	TrackingDroppedRanges  uint64    `json:"tracking_dropped_ranges,omitempty"`
	TrackingDroppedGaps    uint64    `json:"tracking_dropped_gaps,omitempty"`
}

// agentSeqGap 记录一个尚未补齐的缺口区间；补齐后从列表清除，累计计数保留。
type agentSeqGap struct {
	InstanceID string    `json:"instance_id"`
	From       uint64    `json:"from"`
	To         uint64    `json:"to"`
	DetectedAt time.Time `json:"detected_at"`
}

// agentInstanceArchive 记录被淘汰实例的最小完整性证据摘要：
// 实例 ID、最后确认序号、最高连续序号、未补齐缺口摘要、首次发现时间、淘汰时间与原因。
// 历史实例可以不再保留完整运行状态，但未解决的数据完整性问题不得随淘汰直接删除。
type agentInstanceArchive struct {
	InstanceID             string          `json:"instance_id"`
	LastConfirmed          uint64          `json:"last_confirmed_agent_batch_seq"`
	HighestContiguous      uint64          `json:"highest_contiguous_agent_batch_seq"`
	Confirmed              []agentSeqRange `json:"confirmed_ranges,omitempty"`
	MissingRanges          []agentSeqRange `json:"missing_ranges,omitempty"`
	GapCount               uint64          `json:"gap_count,omitempty"`
	UnresolvedGaps         []agentSeqGap   `json:"unresolved_gaps,omitempty"`
	FirstSeenAt            time.Time       `json:"first_seen_at,omitempty"`
	LastSeenAt             time.Time       `json:"last_seen_at,omitempty"`
	EvictedAt              time.Time       `json:"evicted_at"`
	EvictReason            string          `json:"evict_reason"`
	TrackingDegraded       bool            `json:"tracking_degraded,omitempty"`
	TrackingDegradedReason string          `json:"tracking_degraded_reason,omitempty"`
	// ArchiveDigest 为归档记录内容的 SHA-256 摘要（不含本字段），用于检测归档被意外修改或损坏。
	// 注意：普通 SHA-256 只能检测与可信摘要不一致，不能防止可同时修改数据与摘要的攻击者。
	ArchiveDigest string `json:"archive_digest,omitempty"`
}

// computeArchiveDigest 计算归档记录摘要（ArchiveDigest 字段置空后对规范化 JSON 求 SHA-256）。
func computeArchiveDigest(a agentInstanceArchive) string {
	cp := a
	cp.ArchiveDigest = ""
	data, err := json.Marshal(cp)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// sealArchive 为归档记录写入内容摘要。
func sealArchive(a *agentInstanceArchive) {
	if a == nil {
		return
	}
	a.ArchiveDigest = computeArchiveDigest(*a)
}

// verifyArchiveDigest 校验归档记录摘要；空摘要视为旧版本记录（兼容），非空不一致返回错误。
func verifyArchiveDigest(a agentInstanceArchive) error {
	if a.ArchiveDigest == "" {
		return nil
	}
	if got := computeArchiveDigest(a); got != a.ArchiveDigest {
		return fmt.Errorf("归档实例 %q 摘要不匹配（可能被修改或损坏）: stored=%s computed=%s", a.InstanceID, a.ArchiveDigest, got)
	}
	return nil
}

// verifyArchivedInstances 校验全部归档记录摘要，发现不一致时返回错误（启动加载 fail-closed）。
func verifyArchivedInstances(list []agentInstanceArchive) error {
	for i, a := range list {
		if err := verifyArchiveDigest(a); err != nil {
			return fmt.Errorf("归档记录[%d] 校验失败: %w", i, err)
		}
	}
	return nil
}

// incidentAgentSequence 跟踪 Agent 上报的批次序号（按 Agent 启动实例隔离），
// 仅用于数据完整性核对与跳跃告警，不代表服务端提交进度。
// 顶层字段为“当前实例”（最近一次上报所属实例）的摘要，保持旧字段兼容；
// 每个实例的完整状态保存在 Instances 中，支持多个未完成实例并存。
type incidentAgentSequence struct {
	AgentInstanceID                string          `json:"agent_instance_id,omitempty"`
	AgentBatchSeq                  uint64          `json:"agent_batch_seq,omitempty"`                    // 当前实例本次已确认批次序号
	LastConfirmedAgentBatchSeq     uint64          `json:"last_confirmed_agent_batch_seq,omitempty"`     // 当前实例已确认的最大批次序号
	HighestContiguousAgentBatchSeq uint64          `json:"highest_contiguous_agent_batch_seq,omitempty"` // 当前实例从 1 开始的最高连续已确认批次序号
	ConfirmedRanges                []agentSeqRange `json:"confirmed_ranges,omitempty"`                   // 当前实例已确认区间（已合并）
	MissingRanges                  []agentSeqRange `json:"missing_ranges,omitempty"`                     // 当前实例尚未补齐的缺口区间
	TrackingDegraded               bool            `json:"tracking_degraded,omitempty"`                  // 当前实例序号跟踪已降级（超限）
	TrackingDegradedReason         string          `json:"tracking_degraded_reason,omitempty"`           // 当前实例降级原因
	AgentSeqGapCount               uint64          `json:"agent_seq_gap_count,omitempty"`                // 累计发现缺口次数（跨实例）
	AgentSeqGapFilledCount         uint64          `json:"agent_seq_gap_filled_count,omitempty"`         // 累计补齐的缺口区间数（跨实例）
	// Gaps 为当前尚未补齐的缺口区间列表（跨实例，含实例 ID 与发现时间），补齐后清除。
	Gaps []agentSeqGap `json:"gaps,omitempty"`
	// Instances 为各未完成实例的独立序号状态，键为实例 ID（空字符串表示旧 Agent 未带实例 ID）。
	Instances map[string]*agentInstanceSeqState `json:"instances,omitempty"`
	// ArchivedInstances 为已淘汰实例的完整性证据摘要（含未补齐缺口），不再保存完整运行区间跟踪。
	// 归档条目不会被静默删除；超过上限时仅清理没有未补齐缺口且未降级的旧条目。
	ArchivedInstances []agentInstanceArchive `json:"archived_instances,omitempty"`
	// 实例切换/恢复/淘汰记录（用于日志与安全审计，正常切换与历史实例恢复必须可追溯）。
	InstanceSwitchCount    uint64    `json:"instance_switch_count,omitempty"`
	LastInstanceSwitchFrom string    `json:"last_instance_switch_from,omitempty"`
	LastInstanceSwitchTo   string    `json:"last_instance_switch_to,omitempty"`
	LastInstanceSwitchAt   time.Time `json:"last_instance_switch_at,omitempty"`
	RestoredInstanceCount  uint64    `json:"restored_instance_count,omitempty"`
	LastRestoredInstanceID string    `json:"last_restored_instance_id,omitempty"`
	LastRestoredAt         time.Time `json:"last_restored_at,omitempty"`
	EvictedInstanceCount   uint64    `json:"evicted_instance_count,omitempty"`
	LastEvictedInstanceID  string    `json:"last_evicted_instance_id,omitempty"`
	LastEvictedAt          time.Time `json:"last_evicted_at,omitempty"`
	// 兼容旧字段：最近一次发现的缺口。
	LastAgentSeqGapInstanceID string    `json:"last_agent_seq_gap_instance_id,omitempty"`
	LastAgentSeqGapFrom       uint64    `json:"last_agent_seq_gap_from,omitempty"`
	LastAgentSeqGapTo         uint64    `json:"last_agent_seq_gap_to,omitempty"`
	LastAgentSeqGapAt         time.Time `json:"last_agent_seq_gap_at,omitempty"`
}

const (
	maxTrackedAgentInstances = 32
	// 每个实例的已确认/缺失区间上限；超过后触发 tracking_degraded，保留首尾区间并计数。
	maxSeqRangesPerInstance = 64
	// 每个实例的未补齐缺口记录上限与全局缺口记录上限；超限时只拒绝新增单条记录，
	// 绝不删除既有未补齐缺口，同时标记 tracking_degraded 并写入安全审计。
	maxSeqGapsPerInstance = 64
	maxSeqGapsTotal       = 256
	// 归档实例数量上限；超出时只清理没有未补齐缺口且未降级的旧归档，绝不删除未解决完整性问题。
	maxArchivedAgentInstances = 128
)

// gapsForInstance 返回属于指定实例的未补齐缺口副本。
func gapsForInstance(gaps []agentSeqGap, instanceID string) []agentSeqGap {
	var out []agentSeqGap
	for _, g := range gaps {
		if g.InstanceID == instanceID {
			out = append(out, g)
		}
	}
	return out
}

// findArchivedInstance 返回实例在归档列表中的下标，不存在返回 -1。
func findArchivedInstance(list []agentInstanceArchive, instanceID string) int {
	for i := range list {
		if list[i].InstanceID == instanceID {
			return i
		}
	}
	return -1
}

// appendArchivedInstance 追加归档并控制数量上限：仅清理无未补齐缺口且未降级的旧归档；
// 若所有归档都有未解决完整性问题则保留全部（宁可超过软上限也不删除证据）。
func appendArchivedInstance(list []agentInstanceArchive, a agentInstanceArchive) []agentInstanceArchive {
	list = append(list, a)
	if len(list) <= maxArchivedAgentInstances {
		return list
	}
	overflow := len(list) - maxArchivedAgentInstances
	out := make([]agentInstanceArchive, 0, len(list))
	for _, item := range list {
		if overflow > 0 && len(item.UnresolvedGaps) == 0 && !item.TrackingDegraded {
			overflow--
			continue
		}
		out = append(out, item)
	}
	return out
}

// markTrackingDegraded 标记实例序号跟踪降级并累计触发次数。
func markTrackingDegraded(cur *agentInstanceSeqState, reason string, now time.Time) {
	if cur == nil {
		return
	}
	cur.TrackingDegraded = true
	cur.TrackingDegradedReason = reason
	cur.TrackingDegradedAt = now
	cur.TrackingDegradedEvents++
}

// boundSeqRanges 将区间列表限制在 limit 内：保留前 limit-1 个区间与最后一个区间（保持最大序号语义），
// 被省略的中间区间数通过 dropped 返回并计入降级指标。仅在已标记 tracking_degraded 时使用。
func boundSeqRanges(rs []agentSeqRange, limit int) (out []agentSeqRange, dropped int) {
	if len(rs) <= limit {
		return rs, 0
	}
	if limit <= 1 {
		return rs[len(rs)-1:], len(rs) - 1
	}
	out = make([]agentSeqRange, 0, limit)
	out = append(out, rs[:limit-1]...)
	out = append(out, rs[len(rs)-1])
	return out, len(rs) - limit
}

// normalizeSeqRanges 排序并合并相邻/重叠区间。
func normalizeSeqRanges(rs []agentSeqRange) []agentSeqRange {
	cp := make([]agentSeqRange, 0, len(rs))
	for _, r := range rs {
		if r.From == 0 || r.To < r.From {
			continue
		}
		cp = append(cp, r)
	}
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].From != cp[j].From {
			return cp[i].From < cp[j].From
		}
		return cp[i].To < cp[j].To
	})
	out := cp[:0]
	for _, r := range cp {
		// 相邻/重叠合并：r.From-1 == last.To 等价于 r.From == last.To+1，但不会在 last.To==MaxUint64 时溢出。
		if len(out) > 0 && (r.From <= out[len(out)-1].To || r.From-1 == out[len(out)-1].To) {
			if r.To > out[len(out)-1].To {
				out[len(out)-1].To = r.To
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func seqRangeContains(rs []agentSeqRange, n uint64) bool {
	for _, r := range rs {
		if n >= r.From && n <= r.To {
			return true
		}
		if n < r.From {
			return false
		}
	}
	return false
}

func addSeqPoint(rs []agentSeqRange, n uint64) []agentSeqRange {
	cp := append(append([]agentSeqRange(nil), rs...), agentSeqRange{From: n, To: n})
	return normalizeSeqRanges(cp)
}

// computeMissingSeqRanges 计算 [1, max] 内尚未确认的区间。
func computeMissingSeqRanges(confirmed []agentSeqRange, max uint64) []agentSeqRange {
	var out []agentSeqRange
	next := uint64(1)
	for _, r := range confirmed {
		if r.From > next {
			out = append(out, agentSeqRange{From: next, To: r.From - 1})
		}
		if r.To >= next {
			if r.To == math.MaxUint64 {
				return out
			}
			next = r.To + 1
		}
	}
	if max >= next {
		out = append(out, agentSeqRange{From: next, To: max})
	}
	return out
}

// highestContiguousSeq 返回从 1 开始连续已确认的最高批次序号。
func highestContiguousSeq(confirmed []agentSeqRange) uint64 {
	if len(confirmed) > 0 && confirmed[0].From == 1 {
		return confirmed[0].To
	}
	return 0
}

func intersectSeqRanges(a, b []agentSeqRange) []agentSeqRange {
	var out []agentSeqRange
	for _, x := range a {
		for _, y := range b {
			from := x.From
			if y.From > from {
				from = y.From
			}
			to := x.To
			if y.To < to {
				to = y.To
			}
			if from <= to {
				out = append(out, agentSeqRange{From: from, To: to})
			}
		}
	}
	return normalizeSeqRanges(out)
}

// updateSeqGaps 维护尚未补齐的缺口记录列表：
// 每个缺口记录保留最初发现时的区间与时间（不因后续部分补齐而被覆盖），
// 当该缺口区间被已确认批次完全覆盖后清除并计入补齐数量。
// 返回 droppedNew=true 表示新增缺口因达到每实例/全局上限未单独记录（既有未补齐缺口保持不变）。
func updateSeqGaps(gaps []agentSeqGap, instanceID string, missing []agentSeqRange, newGap *agentSeqRange, now time.Time) ([]agentSeqGap, uint64, bool) {
	out := make([]agentSeqGap, 0, len(gaps)+1)
	var filled uint64
	for _, g := range gaps {
		if g.InstanceID != instanceID {
			out = append(out, g)
			continue
		}
		if len(intersectSeqRanges([]agentSeqRange{{From: g.From, To: g.To}}, missing)) == 0 {
			filled++
			continue
		}
		out = append(out, g)
	}
	var droppedNew bool
	if newGap != nil {
		instCount := 0
		for _, g := range out {
			if g.InstanceID == instanceID {
				instCount++
			}
		}
		if instCount >= maxSeqGapsPerInstance || len(out) >= maxSeqGapsTotal {
			// 不删除任何既有未补齐缺口，也不静默丢弃新缺口：由调用方标记 tracking_degraded 并写审计。
			droppedNew = true
		} else {
			out = append(out, agentSeqGap{InstanceID: instanceID, From: newGap.From, To: newGap.To, DetectedAt: now})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].InstanceID != out[j].InstanceID {
			return out[i].InstanceID < out[j].InstanceID
		}
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out, filled, droppedNew
}

func mirrorCurrentAgentSeq(st *incidentAgentSequence, cur *agentInstanceSeqState, batchSeq uint64) {
	st.AgentInstanceID = cur.InstanceID
	st.AgentBatchSeq = batchSeq
	st.LastConfirmedAgentBatchSeq = cur.LastConfirmed
	st.HighestContiguousAgentBatchSeq = cur.HighestContiguous
	st.ConfirmedRanges = append([]agentSeqRange(nil), cur.Confirmed...)
	st.MissingRanges = append([]agentSeqRange(nil), cur.Missing...)
	st.TrackingDegraded = cur.TrackingDegraded
	st.TrackingDegradedReason = cur.TrackingDegradedReason
}

// nextAgentSequence 根据 Agent 上报实例 ID/批次序号推进完整性状态。
// 返回更新后的状态与是否本次发现新的序号跳跃；旧 Agent 未携带序号时保持原状态。
func nextAgentSequence(prev *incidentAgentSequence, rep *model.IncidentReport, now time.Time) (*incidentAgentSequence, bool) {
	if rep == nil || (rep.AgentInstanceID == "" && rep.BatchSeq == 0) {
		return prev, false
	}
	var st incidentAgentSequence
	if prev != nil {
		st = *prev
	}
	// 深拷贝，避免修改旧快照（pending/回滚可能复用 prev）。
	st.ConfirmedRanges = append([]agentSeqRange(nil), st.ConfirmedRanges...)
	st.MissingRanges = append([]agentSeqRange(nil), st.MissingRanges...)
	st.Gaps = append([]agentSeqGap(nil), st.Gaps...)
	archived := make([]agentInstanceArchive, len(st.ArchivedInstances))
	for i, a := range st.ArchivedInstances {
		cp := a
		cp.Confirmed = append([]agentSeqRange(nil), a.Confirmed...)
		cp.MissingRanges = append([]agentSeqRange(nil), a.MissingRanges...)
		cp.UnresolvedGaps = append([]agentSeqGap(nil), a.UnresolvedGaps...)
		archived[i] = cp
	}
	st.ArchivedInstances = archived
	instances := make(map[string]*agentInstanceSeqState, len(st.Instances)+1)
	for k, v := range st.Instances {
		if v == nil {
			continue
		}
		cp := *v
		cp.Confirmed = append([]agentSeqRange(nil), v.Confirmed...)
		cp.Missing = append([]agentSeqRange(nil), v.Missing...)
		instances[k] = &cp
	}
	st.Instances = instances

	instanceID := rep.AgentInstanceID
	if instanceID == "" {
		// 旧 Agent 未带实例 ID：归入当前实例（若尚无则使用空实例键）。
		instanceID = st.AgentInstanceID
	}
	_, existedBefore := st.Instances[instanceID]
	cur := instances[instanceID]
	restored := false
	if cur == nil {
		if idx := findArchivedInstance(st.ArchivedInstances, instanceID); idx >= 0 {
			// 已归档历史实例重新出现：识别为历史实例恢复，恢复其摘要后继续跟踪；
			// 不得当作全新实例自动成为当前实例（除非当前摘要为空）。
			a := st.ArchivedInstances[idx]
			cur = &agentInstanceSeqState{
				InstanceID:             a.InstanceID,
				HighestContiguous:      a.HighestContiguous,
				LastConfirmed:          a.LastConfirmed,
				Confirmed:              append([]agentSeqRange(nil), a.Confirmed...),
				Missing:                append([]agentSeqRange(nil), a.MissingRanges...),
				GapCount:               a.GapCount,
				FirstSeenAt:            a.FirstSeenAt,
				LastSeenAt:             a.LastSeenAt,
				TrackingDegraded:       a.TrackingDegraded,
				TrackingDegradedReason: a.TrackingDegradedReason,
			}
			instances[instanceID] = cur
			st.ArchivedInstances = append(st.ArchivedInstances[:idx], st.ArchivedInstances[idx+1:]...)
			restored = true
			st.RestoredInstanceCount++
			st.LastRestoredInstanceID = instanceID
			st.LastRestoredAt = now
		} else {
			cur = &agentInstanceSeqState{InstanceID: instanceID, FirstSeenAt: now}
			instances[instanceID] = cur
		}
	}
	// 当前实例判定：
	// - 与当前实例相同：更新顶层摘要；
	// - 全新实例（非归档恢复）：成为当前实例，若从其他实例切换则记录切换事件；
	// - 已归档实例恢复或历史实例迟到批次：只更新自身状态，不自动覆盖当前实例摘要。
	isCurrent := st.AgentInstanceID == "" || st.AgentInstanceID == instanceID
	if !existedBefore && !restored {
		if st.AgentInstanceID != "" && st.AgentInstanceID != instanceID {
			st.InstanceSwitchCount++
			st.LastInstanceSwitchFrom = st.AgentInstanceID
			st.LastInstanceSwitchTo = instanceID
			st.LastInstanceSwitchAt = now
		}
		isCurrent = true
	}
	cur.LastSeenAt = now
	if rep.BatchSeq == 0 {
		if isCurrent {
			mirrorCurrentAgentSeq(&st, cur, 0)
		}
		return &st, false
	}
	if seqRangeContains(cur.Confirmed, rep.BatchSeq) {
		// 重复批次：幂等去重，不重复告警、不改变区间。
		if isCurrent {
			mirrorCurrentAgentSeq(&st, cur, rep.BatchSeq)
		}
		return &st, false
	}
	prevMax := cur.LastConfirmed
	cur.Confirmed = addSeqPoint(cur.Confirmed, rep.BatchSeq)
	if len(cur.Confirmed) > maxSeqRangesPerInstance {
		var dropped int
		cur.Confirmed, dropped = boundSeqRanges(cur.Confirmed, maxSeqRangesPerInstance)
		cur.TrackingDroppedRanges += uint64(dropped)
		markTrackingDegraded(cur, "confirmed_ranges_limit_exceeded", now)
	}
	cur.LastConfirmed = cur.Confirmed[len(cur.Confirmed)-1].To
	cur.Missing = computeMissingSeqRanges(cur.Confirmed, cur.LastConfirmed)
	if len(cur.Missing) > maxSeqRangesPerInstance {
		var dropped int
		cur.Missing, dropped = boundSeqRanges(cur.Missing, maxSeqRangesPerInstance)
		cur.TrackingDroppedRanges += uint64(dropped)
		markTrackingDegraded(cur, "missing_ranges_limit_exceeded", now)
	}
	cur.HighestContiguous = highestContiguousSeq(cur.Confirmed)

	gap := false
	var newGap *agentSeqRange
	if prevMax != math.MaxUint64 && rep.BatchSeq > prevMax+1 {
		// 批次序号越过已有最大确认序号：中间区间为新增缺口。
		from := prevMax + 1
		if prevMax == 0 {
			from = 1
		}
		gr := agentSeqRange{From: from, To: rep.BatchSeq - 1}
		newGap = &gr
		cur.GapCount++
		st.AgentSeqGapCount++
		st.LastAgentSeqGapInstanceID = instanceID
		st.LastAgentSeqGapFrom = from
		st.LastAgentSeqGapTo = rep.BatchSeq - 1
		st.LastAgentSeqGapAt = now
		gap = true
	}
	updated, filled, droppedGap := updateSeqGaps(st.Gaps, instanceID, cur.Missing, newGap, now)
	st.Gaps = updated
	st.AgentSeqGapFilledCount += filled
	if droppedGap {
		cur.TrackingDroppedGaps++
		markTrackingDegraded(cur, "seq_gaps_limit_exceeded", now)
	}

	// 控制跟踪实例数量：淘汰最久未活跃的实例（不淘汰当前实例与本次上报实例）。
	if len(instances) > maxTrackedAgentInstances {
		protected := map[string]bool{instanceID: true, st.AgentInstanceID: true}
		var victim string
		var oldest time.Time
		for k, v := range instances {
			if protected[k] || v == nil {
				continue
			}
			if victim == "" || v.LastSeenAt.Before(oldest) {
				victim, oldest = k, v.LastSeenAt
			}
		}
		if victim != "" {
			v := instances[victim]
			if v != nil {
				archive := agentInstanceArchive{
					InstanceID:             victim,
					LastConfirmed:          v.LastConfirmed,
					HighestContiguous:      v.HighestContiguous,
					Confirmed:              append([]agentSeqRange(nil), v.Confirmed...),
					MissingRanges:          append([]agentSeqRange(nil), v.Missing...),
					GapCount:               v.GapCount,
					UnresolvedGaps:         gapsForInstance(st.Gaps, victim),
					FirstSeenAt:            v.FirstSeenAt,
					LastSeenAt:             v.LastSeenAt,
					EvictedAt:              now,
					EvictReason:            "max_tracked_instances_exceeded",
					TrackingDegraded:       v.TrackingDegraded,
					TrackingDegradedReason: v.TrackingDegradedReason,
				}
				sealArchive(&archive)
				st.ArchivedInstances = appendArchivedInstance(st.ArchivedInstances, archive)
				st.EvictedInstanceCount++
				st.LastEvictedInstanceID = victim
				st.LastEvictedAt = now
			}
			delete(instances, victim)
			// 保留该实例的未补齐缺口证据（st.Gaps 不随实例淘汰删除）；
			// 仅当该实例之后重新出现并补齐时由 updateSeqGaps 正常清除并计入补齐。
		}
	}

	if isCurrent {
		mirrorCurrentAgentSeq(&st, cur, rep.BatchSeq)
	}
	return &st, gap
}

func formatSeqRanges(rs []agentSeqRange) string {
	if len(rs) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		if r.From == r.To {
			parts = append(parts, fmt.Sprintf("%d", r.From))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r.From, r.To))
		}
	}
	return strings.Join(parts, ",")
}

type incidentCommitPending struct {
	EventCommitSeq          uint64          `json:"event_commit_seq"`
	IncidentSnapshotVersion uint64          `json:"incident_snapshot_version"`
	HostSnapshotVersion     uint64          `json:"host_snapshot_version"`
	IncidentSnapshotSHA256  string          `json:"incident_snapshot_sha256"`
	HostSnapshot            json.RawMessage `json:"host_snapshot"`
	// AgentSeq 为本次待提交事务对应的 Agent 序号状态，仅在最终提交记录中生效。
	AgentSeq *incidentAgentSequence `json:"agent_seq,omitempty"`
	// IncidentDirSyncFailed 记录本次 pending 的 incident 快照写入是否在 rename 后
	// 父目录 fsync 阶段失败（errDirSync）。文件内容可读/SHA-256 匹配不代表目录项已持久化，
	// 恢复时必须重新确认目录持久化边界。
	IncidentDirSyncFailed bool `json:"incident_dir_sync_failed,omitempty"`
}

type incidentMemoryBackup struct {
	nodes    []*model.IntrusionNode
	closeOps map[string]string
	version  uint64
	dirty    bool
}

func (s *incidentStore) backupAgentLocked(agentID string) (incidentMemoryBackup, error) {
	data, err := json.Marshal(s.nodes[agentID])
	if err != nil {
		return incidentMemoryBackup{}, err
	}
	var nodes []*model.IntrusionNode
	if err := json.Unmarshal(data, &nodes); err != nil {
		return incidentMemoryBackup{}, err
	}
	ops := make(map[string]string, len(s.closeOps[agentID]))
	for id, opID := range s.closeOps[agentID] {
		ops[id] = opID
	}
	return incidentMemoryBackup{nodes: nodes, closeOps: ops, version: s.versions[agentID], dirty: s.dirty[agentID]}, nil
}

func (s *incidentStore) restoreAgentLocked(agentID string, backup incidentMemoryBackup) {
	s.nodes[agentID] = backup.nodes
	if len(backup.closeOps) == 0 {
		delete(s.closeOps, agentID)
	} else {
		s.closeOps[agentID] = backup.closeOps
	}
	s.versions[agentID] = backup.version
	if backup.dirty {
		s.dirty[agentID] = true
	} else {
		delete(s.dirty, agentID)
	}
}

func incidentSnapshotHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *AnomalyStore) incidentCommitPath(agentID string) string {
	return filepath.Join(s.dir, "incident-commits", safeName(agentID)+".json")
}

func (s *AnomalyStore) writeIncidentCommit(record incidentCommitRecord) error {
	if record.AgentID == "" {
		return os.ErrInvalid
	}
	if err := ensurePrivateDirectory(filepath.Join(s.dir, "incident-commits"), 0o700); err != nil {
		return fmt.Errorf("创建入侵提交记录目录失败: %w", err)
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("编码入侵提交记录失败: %w", err)
	}
	write := s.writeIncidentCommitFn
	if write == nil {
		write = atomicWritePrivate
	}
	return write(s.incidentCommitPath(record.AgentID), data)
}

func (s *AnomalyStore) loadIncidentCommitRecords() error {
	dir := filepath.Join(s.dir, "incident-commits")
	if err := ensurePrivateDirectory(dir, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("读取入侵提交记录目录 %s 失败: %w", dir, err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		fileAgentID := strings.TrimSuffix(entry.Name(), ".json")
		data, err := readAgentDataFile(path, fileAgentID)
		if err != nil {
			return err
		}
		var record incidentCommitRecord
		if err := json.Unmarshal(data, &record); err != nil {
			return fmt.Errorf("解析入侵提交记录 %s 失败: %w", path, err)
		}
		if err := validateAgentDataFilename(path, record.AgentID); err != nil {
			return err
		}
		if record.EventCommitSeq != record.IncidentSnapshotVersion || record.EventCommitSeq != record.HostSnapshotVersion {
			return fmt.Errorf("入侵提交记录 %s 的提交序号与快照版本不一致，拒绝启动", path)
		}
		if record.AgentSeq != nil {
			if err := verifyArchivedInstances(record.AgentSeq.ArchivedInstances); err != nil {
				return fmt.Errorf("入侵提交记录 %s 的归档实例校验失败，拒绝启动: %w", path, err)
			}
		}
		if record.Pending != nil {
			pending := record.Pending
			if pending.EventCommitSeq != record.EventCommitSeq+1 ||
				pending.IncidentSnapshotVersion != record.IncidentSnapshotVersion+1 ||
				pending.HostSnapshotVersion != record.HostSnapshotVersion+1 ||
				len(pending.HostSnapshot) == 0 || pending.IncidentSnapshotSHA256 == "" {
				return fmt.Errorf("入侵提交记录 %s 的 pending 版本关系无效，拒绝启动", path)
			}
			if pending.AgentSeq != nil {
				if err := verifyArchivedInstances(pending.AgentSeq.ArchivedInstances); err != nil {
					return fmt.Errorf("入侵提交记录 %s 的 pending 归档实例校验失败，拒绝启动: %w", path, err)
				}
			}
			var host model.HostState
			if err := json.Unmarshal(pending.HostSnapshot, &host); err != nil || host.ID != record.AgentID ||
				host.IncidentSnapshotVersion != pending.IncidentSnapshotVersion || host.HostSnapshotVersion != pending.HostSnapshotVersion {
				return fmt.Errorf("入侵提交记录 %s 的 pending 主机快照无效，拒绝启动", path)
			}
		}
		s.incidentCommits[record.AgentID] = record
	}
	return nil
}

func (s *AnomalyStore) incidentSnapshotOnDisk(agentID string) ([]byte, error) {
	data, err := readAgentDataFile(s.inc.path(agentID), agentID)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

func (s *AnomalyStore) hostSnapshotOnDisk(agentID string) (model.HostState, bool, error) {
	data, err := readAgentDataFile(s.hostPath(agentID), agentID)
	if errors.Is(err, os.ErrNotExist) {
		return model.HostState{}, false, nil
	}
	if err != nil {
		return model.HostState{}, false, err
	}
	var host model.HostState
	if err := json.Unmarshal(data, &host); err != nil {
		return model.HostState{}, false, fmt.Errorf("解析主机快照 %s 失败: %w", s.hostPath(agentID), err)
	}
	if host.ID != agentID {
		return model.HostState{}, false, fmt.Errorf("主机快照 AgentID 不匹配: path=%s id=%q", s.hostPath(agentID), host.ID)
	}
	return host, true, nil
}

// ensureCommitBaseline installs a durable version-zero record before a new Agent's first
// incident transaction can modify either snapshot. Legacy snapshots are bootstrapped only
// when both version fields are zero; any versioned data without its record is ambiguous.
func (s *AnomalyStore) ensureCommitBaseline(agentID string) error {
	if _, ok := s.incidentCommits[agentID]; ok {
		return nil
	}
	incidentVersion := s.inc.versions[agentID]
	hostVersion := uint64(0)
	if host := s.hosts[agentID]; host != nil {
		hostVersion = host.HostSnapshotVersion
		if host.IncidentSnapshotVersion != 0 || hostVersion != 0 {
			return fmt.Errorf("Agent %q 快照已有版本但缺少提交记录，拒绝自动猜测", agentID)
		}
	}
	if incidentVersion != 0 {
		return fmt.Errorf("Agent %q 入侵快照已有版本 %d 但缺少提交记录，拒绝自动猜测", agentID, incidentVersion)
	}
	data, err := s.incidentSnapshotOnDisk(agentID)
	if err != nil {
		return err
	}
	record := incidentCommitRecord{AgentID: agentID}
	if len(data) > 0 {
		record.IncidentSnapshotSHA256 = incidentSnapshotHash(data)
	}
	if err := s.writeIncidentCommit(record); err != nil {
		return fmt.Errorf("写入 Agent %q 初始入侵提交记录失败: %w", agentID, err)
	}
	s.incidentCommits[agentID] = record
	return nil
}

// persistIncidentMutationLocked persists one already-applied incident mutation. The caller
// holds incidentApplyMu and inc.mu, and must supply a pre-mutation backup for prepare rollback.
func (s *AnomalyStore) persistIncidentMutationLocked(agentID string, backup incidentMemoryBackup, report *model.IncidentReport) error {
	committed, ok := s.incidentCommits[agentID]
	if !ok || committed.Pending != nil {
		return fmt.Errorf("Agent %q 缺少干净的入侵提交基线", agentID)
	}
	pending := &incidentCommitPending{
		EventCommitSeq:          committed.EventCommitSeq + 1,
		IncidentSnapshotVersion: committed.IncidentSnapshotVersion + 1,
		HostSnapshotVersion:     committed.HostSnapshotVersion + 1,
	}
	s.inc.versions[agentID] = pending.IncidentSnapshotVersion
	incidentData, err := s.inc.snapshotDataLocked(agentID, pending.IncidentSnapshotVersion)
	if err != nil {
		s.inc.restoreAgentLocked(agentID, backup)
		return err
	}
	pending.IncidentSnapshotSHA256 = incidentSnapshotHash(incidentData)
	seqState, seqGap := nextAgentSequence(committed.AgentSeq, report, time.Now())
	if seqGap && seqState != nil {
		log.Printf("[server][INTEGRITY] Agent %q 上报批次序号跳跃: instance=%s missing=%d..%d last_confirmed=%d contiguous=%d missing_ranges=%s",
			agentID, seqState.LastAgentSeqGapInstanceID, seqState.LastAgentSeqGapFrom, seqState.LastAgentSeqGapTo,
			seqState.LastConfirmedAgentBatchSeq, seqState.HighestContiguousAgentBatchSeq,
			formatSeqRanges(seqState.MissingRanges))
	}
	if seqState != nil && committed.AgentSeq != nil && seqState.AgentSeqGapFilledCount > committed.AgentSeq.AgentSeqGapFilledCount {
		log.Printf("[server][INTEGRITY] Agent %q 上报批次序号缺口补齐: instance=%s filled=%d missing_ranges=%s contiguous=%d",
			agentID, seqState.AgentInstanceID,
			seqState.AgentSeqGapFilledCount-committed.AgentSeq.AgentSeqGapFilledCount,
			formatSeqRanges(seqState.MissingRanges), seqState.HighestContiguousAgentBatchSeq)
	}
	if seqState != nil && report != nil && report.BatchSeq > 0 {
		iid := report.AgentInstanceID
		if iid == "" {
			iid = seqState.AgentInstanceID
		}
		curInst := seqState.Instances[iid]
		var prevInst *agentInstanceSeqState
		if committed.AgentSeq != nil {
			prevInst = committed.AgentSeq.Instances[iid]
		}
		// 仅在首次降级或降级原因变化时写审计（避免降级期间每批上报都追加一条审计记录）；
		// 后续超限次数与丢弃计数持续记录在序号状态中。
		if curInst != nil && curInst.TrackingDegraded &&
			(prevInst == nil || !prevInst.TrackingDegraded || curInst.TrackingDegradedReason != prevInst.TrackingDegradedReason) {
			detail := fmt.Sprintf("instance=%s reason=%s degraded_events=%d dropped_ranges=%d dropped_gaps=%d confirmed_ranges=%d missing_ranges=%d gaps=%d",
				iid, curInst.TrackingDegradedReason, curInst.TrackingDegradedEvents,
				curInst.TrackingDroppedRanges, curInst.TrackingDroppedGaps,
				len(curInst.Confirmed), len(curInst.Missing), len(seqState.Gaps))
			log.Printf("[server][INTEGRITY] Agent %q 序号跟踪降级(tracking_degraded): %s", agentID, detail)
			s.writeSeqAudit(AuditEvent{
				Actor:  "system",
				Role:   Role("system"),
				Action: "integrity.tracking_degraded",
				Target: agentID,
				Reason: curInst.TrackingDegradedReason,
				After:  detail,
				Result: "degraded",
				Source: "agent.report",
			})
		}
	}
	if seqState != nil {
		var prevSwitch, prevRestore, prevEvict uint64
		if committed.AgentSeq != nil {
			prevSwitch = committed.AgentSeq.InstanceSwitchCount
			prevRestore = committed.AgentSeq.RestoredInstanceCount
			prevEvict = committed.AgentSeq.EvictedInstanceCount
		}
		if seqState.InstanceSwitchCount > prevSwitch {
			detail := fmt.Sprintf("from=%s to=%s switches=%d at=%s",
				seqState.LastInstanceSwitchFrom, seqState.LastInstanceSwitchTo,
				seqState.InstanceSwitchCount, seqState.LastInstanceSwitchAt.Format(time.RFC3339))
			log.Printf("[server][INTEGRITY] Agent %q 实例切换(instance_switch): %s", agentID, detail)
			s.writeSeqAudit(AuditEvent{
				Actor: "system", Role: Role("system"), Action: "integrity.instance_switch",
				Target: agentID, Reason: "agent_instance_switched", After: detail,
				Result: "recorded", Source: "agent.report",
			})
		}
		if seqState.RestoredInstanceCount > prevRestore {
			detail := fmt.Sprintf("instance=%s restored_count=%d archived_remaining=%d at=%s",
				seqState.LastRestoredInstanceID, seqState.RestoredInstanceCount,
				len(seqState.ArchivedInstances), seqState.LastRestoredAt.Format(time.RFC3339))
			log.Printf("[server][INTEGRITY] Agent %q 已归档历史实例重新出现(instance_restored): %s", agentID, detail)
			s.writeSeqAudit(AuditEvent{
				Actor: "system", Role: Role("system"), Action: "integrity.instance_restored",
				Target: agentID, Reason: "archived_instance_reappeared", After: detail,
				Result: "historical", Source: "agent.report",
			})
		}
		if seqState.EvictedInstanceCount > prevEvict {
			detail := fmt.Sprintf("instance=%s evicted_count=%d archived=%d at=%s",
				seqState.LastEvictedInstanceID, seqState.EvictedInstanceCount,
				len(seqState.ArchivedInstances), seqState.LastEvictedAt.Format(time.RFC3339))
			log.Printf("[server][INTEGRITY] Agent %q 历史实例归档(instance_evicted): %s", agentID, detail)
			s.writeSeqAudit(AuditEvent{
				Actor: "system", Role: Role("system"), Action: "integrity.instance_evicted",
				Target: agentID, Reason: "max_tracked_instances_exceeded", After: detail,
				Result: "archived", Source: "agent.report",
			})
		}
	}
	pending.AgentSeq = seqState
	active, unknown := s.inc.statsLocked(agentID)

	s.mu.Lock()
	hostExisted := s.hosts[agentID] != nil
	oldHostDirty := s.hostDirty[agentID]
	h := s.hostLocked(agentID, time.Now())
	oldActive, oldUnknown := h.ActiveIncidents, h.UnknownIncidents
	oldIncidentVersion, oldHostVersion := h.IncidentSnapshotVersion, h.HostSnapshotVersion
	h.ActiveIncidents, h.UnknownIncidents = active, unknown
	h.IncidentSnapshotVersion = pending.IncidentSnapshotVersion
	h.HostSnapshotVersion = pending.HostSnapshotVersion
	hostData, err := json.MarshalIndent(h, "", "  ")
	s.mu.Unlock()
	if err != nil {
		s.inc.restoreAgentLocked(agentID, backup)
		s.mu.Lock()
		if hostExisted {
			h.ActiveIncidents, h.UnknownIncidents = oldActive, oldUnknown
			h.IncidentSnapshotVersion, h.HostSnapshotVersion = oldIncidentVersion, oldHostVersion
		} else {
			delete(s.hosts, agentID)
		}
		if oldHostDirty {
			s.hostDirty[agentID] = true
		} else {
			delete(s.hostDirty, agentID)
		}
		s.mu.Unlock()
		return fmt.Errorf("编码主机快照失败 Agent=%q: %w", agentID, err)
	}
	pending.HostSnapshot = append(json.RawMessage(nil), hostData...)
	record := incidentCommitRecord{
		AgentID:                 agentID,
		EventCommitSeq:          committed.EventCommitSeq,
		IncidentSnapshotVersion: committed.IncidentSnapshotVersion,
		HostSnapshotVersion:     committed.HostSnapshotVersion,
		IncidentSnapshotSHA256:  committed.IncidentSnapshotSHA256,
		AgentSeq:                committed.AgentSeq,
		Pending:                 pending,
	}
	if err := s.writeIncidentCommit(record); err != nil {
		s.inc.restoreAgentLocked(agentID, backup)
		s.mu.Lock()
		if hostExisted {
			h.ActiveIncidents, h.UnknownIncidents = oldActive, oldUnknown
			h.IncidentSnapshotVersion, h.HostSnapshotVersion = oldIncidentVersion, oldHostVersion
		} else {
			delete(s.hosts, agentID)
		}
		if oldHostDirty {
			s.hostDirty[agentID] = true
		} else {
			delete(s.hostDirty, agentID)
		}
		s.mu.Unlock()
		return fmt.Errorf("写入 Agent %q pending 提交记录失败: %w", agentID, err)
	}
	s.incidentCommits[agentID] = record
	s.inc.dirty[agentID] = true
	s.mu.Lock()
	s.hostDirty[agentID] = true
	s.mu.Unlock()
	writeIncident := s.inc.writeSnapshot
	if writeIncident == nil {
		writeIncident = atomicWritePrivate
	}
	if err := ensurePrivateDirectory(s.inc.dir, 0o755); err != nil {
		return fmt.Errorf("%w: 准备入侵快照目录失败 Agent=%q: %w", errIncidentPersistenceIndeterminate, agentID, err)
	}
	if err := writeIncident(s.inc.path(agentID), incidentData); err != nil {
		if errors.Is(err, errDirSync) {
			// rename 可能已成功但父目录 fsync 失败：内容可读不能证明目录项持久化。
			// 显式记录未确认标记（尽力持久化），并保留 indeterminate 错误，绝不返回 durable ACK。
			pending.IncidentDirSyncFailed = true
			s.incidentCommits[agentID] = record
			if markErr := s.writeIncidentCommit(record); markErr != nil {
				return fmt.Errorf("%w: 入侵快照父目录 fsync 失败且未能持久化未确认标记 Agent=%q: %w; mark=%w",
					errIncidentPersistenceIndeterminate, agentID, err, markErr)
			}
			return fmt.Errorf("%w: 入侵快照父目录 fsync 失败（rename 可能已生效但目录未持久化，重试必须重新确认）Agent=%q: %w",
				errIncidentPersistenceIndeterminate, agentID, err)
		}
		return fmt.Errorf("%w: 写入入侵快照失败 Agent=%q: %v", errIncidentPersistenceIndeterminate, agentID, err)
	}
	delete(s.inc.dirty, agentID)
	writeHost := s.writeHostSnapshot
	if writeHost == nil {
		writeHost = atomicWrite
	}
	if err := writeHost(s.hostPath(agentID), hostData); err != nil {
		s.mu.Lock()
		s.hostDirty[agentID] = true
		s.mu.Unlock()
		return fmt.Errorf("%w: 入侵节点快照已持久化，但主机统计快照失败（部分提交）Agent=%q: %w", errIncidentPersistenceIndeterminate, agentID, err)
	}
	finalRecord := incidentCommitRecord{
		AgentID:                 agentID,
		EventCommitSeq:          pending.EventCommitSeq,
		IncidentSnapshotVersion: pending.IncidentSnapshotVersion,
		HostSnapshotVersion:     pending.HostSnapshotVersion,
		IncidentSnapshotSHA256:  pending.IncidentSnapshotSHA256,
		AgentSeq:                committed.AgentSeq,
	}
	if pending.AgentSeq != nil {
		finalRecord.AgentSeq = pending.AgentSeq
	}
	if err := s.writeIncidentCommit(finalRecord); err != nil {
		return fmt.Errorf("%w: 完成 Agent %q 提交记录失败: %w", errIncidentPersistenceIndeterminate, agentID, err)
	}
	s.incidentCommits[agentID] = finalRecord
	s.mu.Lock()
	delete(s.hostDirty, agentID)
	s.mu.Unlock()
	return nil
}

// resumeIncidentCommit finishes a prepared transaction only when the durable incident
// snapshot matches its recorded hash. If neither old nor prepared state can be proven, it
// fails closed. Startup may abort a prepared transaction only when the old incident snapshot
// is still intact; the Agent then safely retries because it never received durable ACK.
func (s *AnomalyStore) resumeIncidentCommit(agentID string, startup bool) error {
	record, ok := s.incidentCommits[agentID]
	if !ok || record.Pending == nil {
		return nil
	}
	pending := record.Pending
	diskIncident, err := s.incidentSnapshotOnDisk(agentID)
	if err != nil {
		return fmt.Errorf("读取待恢复入侵快照失败 Agent=%q: %w", agentID, err)
	}
	diskHash := ""
	if len(diskIncident) > 0 {
		diskHash = incidentSnapshotHash(diskIncident)
	}
	if diskHash == pending.IncidentSnapshotSHA256 {
		// 即使 SHA-256 匹配，也不能跳过 incident 快照的持久化确认：
		// 上次写入可能在 rename 后父目录 fsync 失败（errDirSync），或进程在目录 fsync 前崩溃。
		// 文件可读只证明数据页存在，不证明目录项已获得持久化保证；重新原子写入相同快照
		//（写入临时文件 → fsync → rename → 父目录 fsync），成功后才继续 host 与 committed journal。
		if err := s.confirmIncidentSnapshotDurable(agentID, diskIncident); err != nil {
			return fmt.Errorf("重新确认 pending 入侵快照目录持久化失败 Agent=%q: %w", agentID, err)
		}
	}
	if diskHash != pending.IncidentSnapshotSHA256 {
		if diskHash != record.IncidentSnapshotSHA256 {
			return fmt.Errorf("Agent %q 入侵快照既不匹配已提交版本也不匹配 pending 版本，拒绝启动/继续服务", agentID)
		}
		if startup {
			host, exists, err := s.hostSnapshotOnDisk(agentID)
			if err != nil {
				return err
			}
			if exists && (host.IncidentSnapshotVersion != record.IncidentSnapshotVersion || host.HostSnapshotVersion != record.HostSnapshotVersion) {
				return fmt.Errorf("Agent %q 入侵快照仍是旧版本，但主机快照不是已提交版本，拒绝自动清除 pending", agentID)
			}
			if !exists && record.HostSnapshotVersion != 0 {
				return fmt.Errorf("Agent %q 入侵快照仍是旧版本，但已提交主机快照缺失，拒绝自动清除 pending", agentID)
			}
			if err := s.writeIncidentCommit(record); err != nil {
				return fmt.Errorf("清除未执行的 pending 提交失败 Agent=%q: %w", agentID, err)
			}
			record.Pending = nil
			s.incidentCommits[agentID] = record
			return nil
		}
		// The in-memory state may already contain this transaction even if rename did not.
		s.inc.mu.Lock()
		data, dataErr := s.inc.snapshotDataLocked(agentID, pending.IncidentSnapshotVersion)
		s.inc.mu.Unlock()
		if dataErr != nil || incidentSnapshotHash(data) != pending.IncidentSnapshotSHA256 {
			return fmt.Errorf("Agent %q pending 入侵快照无法由内存状态重建，拒绝覆盖磁盘", agentID)
		}
		if err := s.confirmIncidentSnapshotDurable(agentID, data); err != nil {
			return fmt.Errorf("恢复 pending 入侵快照失败 Agent=%q: %w", agentID, err)
		}
	}

	host, hostExists, err := s.hostSnapshotOnDisk(agentID)
	if err != nil {
		return err
	}
	if hostExists {
		oldPair := host.IncidentSnapshotVersion == record.IncidentSnapshotVersion && host.HostSnapshotVersion == record.HostSnapshotVersion
		pendingPair := host.IncidentSnapshotVersion == pending.IncidentSnapshotVersion && host.HostSnapshotVersion == pending.HostSnapshotVersion
		if !oldPair && !pendingPair {
			return fmt.Errorf("Agent %q 主机快照版本既非已提交也非 pending 版本，拒绝自动恢复", agentID)
		}
	}
	// The incident snapshot hash proves the prepared transaction reached its first data write;
	// the corresponding host snapshot may still be absent if the process stopped between writes.
	writeHost := s.writeHostSnapshot
	if writeHost == nil {
		writeHost = atomicWrite
	}
	if err := writeHost(s.hostPath(agentID), pending.HostSnapshot); err != nil {
		return fmt.Errorf("恢复 pending 主机快照失败 Agent=%q: %w", agentID, err)
	}

	committed := incidentCommitRecord{
		AgentID:                 agentID,
		EventCommitSeq:          pending.EventCommitSeq,
		IncidentSnapshotVersion: pending.IncidentSnapshotVersion,
		HostSnapshotVersion:     pending.HostSnapshotVersion,
		IncidentSnapshotSHA256:  pending.IncidentSnapshotSHA256,
		AgentSeq:                record.AgentSeq,
	}
	if pending.AgentSeq != nil {
		committed.AgentSeq = pending.AgentSeq
	}
	if err := s.writeIncidentCommit(committed); err != nil {
		return fmt.Errorf("完成 Agent %q 入侵提交记录失败: %w", agentID, err)
	}
	s.incidentCommits[agentID] = committed
	s.inc.mu.Lock()
	s.inc.versions[agentID] = committed.IncidentSnapshotVersion
	delete(s.inc.dirty, agentID)
	s.inc.mu.Unlock()
	var recoveredHost model.HostState
	if err := json.Unmarshal(pending.HostSnapshot, &recoveredHost); err != nil {
		return fmt.Errorf("解析已恢复的主机快照失败 Agent=%q: %w", agentID, err)
	}
	s.mu.Lock()
	s.hosts[agentID] = &recoveredHost
	delete(s.hostDirty, agentID)
	s.mu.Unlock()
	return nil
}

// confirmIncidentSnapshotDurable 重新执行 incident 快照的完整原子写并确认父目录 fsync。
// 仅在 pending 恢复路径调用：文件内容匹配不等于目录项已持久化，必须重新确认该持久化边界。
func (s *AnomalyStore) confirmIncidentSnapshotDurable(agentID string, data []byte) error {
	if err := ensurePrivateDirectory(s.inc.dir, 0o755); err != nil {
		return err
	}
	write := s.inc.writeSnapshot
	if write == nil {
		write = atomicWritePrivate
	}
	return write(s.inc.path(agentID), data)
}

func (s *AnomalyStore) reconcileIncidentCommits() error {
	if err := s.loadIncidentCommitRecords(); err != nil {
		return err
	}
	agents := make(map[string]bool, len(s.hosts)+len(s.inc.versions)+len(s.incidentCommits))
	for id := range s.hosts {
		agents[id] = true
	}
	for id := range s.inc.versions {
		agents[id] = true
	}
	for id := range s.incidentCommits {
		agents[id] = true
	}
	for agentID := range agents {
		bootstrappedLegacy := false
		if _, ok := s.incidentCommits[agentID]; !ok {
			if err := s.ensureCommitBaseline(agentID); err != nil {
				return err
			}
			bootstrappedLegacy = true
		}
		if err := s.resumeIncidentCommit(agentID, true); err != nil {
			return err
		}
		record := s.incidentCommits[agentID]
		incidentData, err := s.incidentSnapshotOnDisk(agentID)
		if err != nil {
			return err
		}
		incidentHash := ""
		if len(incidentData) > 0 {
			incidentHash = incidentSnapshotHash(incidentData)
		}
		if incidentHash != record.IncidentSnapshotSHA256 || s.inc.versions[agentID] != record.IncidentSnapshotVersion {
			return fmt.Errorf("Agent %q 入侵快照与提交记录版本/摘要不一致，拒绝启动", agentID)
		}
		h, exists := s.hosts[agentID]
		if !exists {
			if record.HostSnapshotVersion != 0 {
				return fmt.Errorf("Agent %q 已提交主机快照缺失，拒绝启动", agentID)
			}
			h = &model.HostState{ID: agentID, Hostname: agentID}
			s.hosts[agentID] = h
		}
		if h.IncidentSnapshotVersion != record.IncidentSnapshotVersion || h.HostSnapshotVersion != record.HostSnapshotVersion {
			return fmt.Errorf("Agent %q 主机快照版本与提交记录不一致，拒绝启动", agentID)
		}
		active, unknown := s.inc.Stats(agentID)
		if h.ActiveIncidents != active || h.UnknownIncidents != unknown {
			if !bootstrappedLegacy {
				return fmt.Errorf("Agent %q 主机快照中的权威入侵统计与 incident Store 不一致，拒绝启动", agentID)
			}
			h.ActiveIncidents, h.UnknownIncidents = active, unknown
			s.mu.Lock()
			if err := s.flushHostLocked(agentID); err != nil {
				s.mu.Unlock()
				return fmt.Errorf("启动时重建 Agent %q 权威入侵统计失败: %w", agentID, err)
			}
			s.mu.Unlock()
		}
	}
	return nil
}
