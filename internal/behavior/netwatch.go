package behavior

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 网络事件规则：基于 NetEvent（auditd connect / eBPF / 快照补充）判断反弹外联、服务异常外联、容器异常网络。

// suspiciousRemotePorts 常见反弹 Shell / 后门 / 矿池端口。
var suspiciousRemotePorts = map[int]bool{
	4444: true, 4445: true, 1337: true, 31337: true, 6667: true, 6666: true,
	5555: true, 7777: true, 9001: true, 1080: true, 3389: true, 5900: true,
	3333: true, 14444: true, 12345: true, 4455: true, 11211: true, 27017: true,
}

// businessRemotePorts 常见业务出站端口（服务进程连接这些端口视为正常业务）。
var businessRemotePorts = map[int]bool{
	80: true, 443: true, 3306: true, 5432: true, 6379: true, 27017: true,
	4000: true, 2379: true, 2380: true, 9090: true, 9200: true, 9300: true,
	5672: true, 9092: true, 2181: true, 53: true, 22: true,
}

func isLoopbackOrEmpty(ip string) bool {
	if ip == "" {
		return true
	}
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.IsLoopback()
}

// EvaluateNetEvent 对一条网络连接事件套用规则，返回行为事件（0 或 1 条）。
func EvaluateNetEvent(ev model.NetEvent, hostID string) []model.BehaviorEvent {
	if ev.Direction != "outbound" || ev.RemoteIP == "" || ev.RemotePort <= 0 {
		return nil
	}
	if !ev.Success || ev.State == "failed" {
		return nil
	}
	if isLoopbackOrEmpty(ev.RemoteIP) {
		return nil
	}
	comm := normalizeComm(ev.Comm)
	remote := net.JoinHostPort(ev.RemoteIP, itoa(ev.RemotePort))

	rule, sev, title := "", model.High, ""
	switch {
	case (matchProc(shellProcs, comm) || matchProc(interpreterProcs, comm) || matchProc(netToolProcs, comm)) && suspiciousRemotePorts[ev.RemotePort]:
		rule, sev, title = "BEH-014", model.Critical, "反弹 Shell 外联"
	case IsServiceProc(comm) && !businessRemotePorts[ev.RemotePort]:
		rule, sev, title = "BEH-022", model.High, "服务进程异常外联"
	case ev.Container != nil && suspiciousRemotePorts[ev.RemotePort]:
		rule, sev, title = "BEH-020", model.High, "容器异常网络"
	default:
		return nil
	}

	target := fmt.Sprintf("%s(%s) → %s", comm, ev.Proto, remote)
	e := model.BehaviorEvent{
		Time:         ev.Time,
		Rule:         rule,
		Severity:     sev,
		Title:        title,
		Target:       target,
		Detail:       fmt.Sprintf("进程 %s(pid=%d, exe=%s) 发起 %s 连接到 %s", comm, ev.Proc.PID, ev.Exe, ev.Proto, remote),
		Advice:       "确认该外联是否业务需要；非预期时立即阻断目标地址，排查进程来源、父进程与登录记录",
		MITRE:        RuleMetaOf(rule).MITRE,
		Container:    ev.Container,
		Proc:         &ev.Proc,
		Comm:         comm,
		Network:      []model.NetEvent{ev},
		Source:       ev.Source,
		TimeSource:   ev.TimeSource,
		Completeness: ev.Completeness,
	}
	if ev.EventID != "" {
		e.EventID = ev.EventID
	}
	e.Evidence = append(e.Evidence, model.Evidence{Kind: "socket", Value: ev.Proto + " -> " + remote})
	if ev.Exe != "" {
		e.Evidence = append(e.Evidence, model.Evidence{Kind: "exe", Value: ev.Exe})
	}
	attachContext(&e, hostID, nil)
	return []model.BehaviorEvent{e}
}

// EvaluateNetEvents 批量评估。
func EvaluateNetEvents(events []model.NetEvent, hostID string) []model.BehaviorEvent {
	var out []model.BehaviorEvent
	for _, ev := range events {
		out = append(out, EvaluateNetEvent(ev, hostID)...)
	}
	return out
}

// EvaluateFileEvents 批量评估。
func EvaluateFileEvents(events []model.FileEvent, hostID string) []model.BehaviorEvent {
	var out []model.BehaviorEvent
	for _, ev := range events {
		out = append(out, EvaluateFileEvent(ev, hostID)...)
	}
	return out
}

// 避免 strings 未使用（保留给后续规则扩展）。
var _ = strings.ToLower

// ResolveNetProto 通过 /proc/<pid>/fd/<fd> 反查 socket inode，在 /proc/<pid>/net/{tcp,tcp6,udp,udp6}
// 中确定真实协议（audit 的 connect/accept/bind 记录不直接携带 socket 类型）。
// 进程已退出或无法读取时保持解析器给出的默认协议（tcp/tcp6）。
func ResolveNetProto(root *fsutil.Root, ev *model.NetEvent) {
	if root == nil || ev == nil || ev.FD <= 0 || ev.Proc.PID <= 0 {
		return
	}
	base := "/proc/" + strconv.Itoa(ev.Proc.PID)
	link, err := os.Readlink(root.Path(base + "/fd/" + strconv.Itoa(ev.FD)))
	if err != nil {
		return
	}
	if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
		return
	}
	inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
	for _, f := range []struct{ path, proto string }{
		{"/net/tcp", "tcp"}, {"/net/tcp6", "tcp6"}, {"/net/udp", "udp"}, {"/net/udp6", "udp6"},
	} {
		lines, err := root.ReadLines(base + f.path)
		if err != nil {
			continue
		}
		for i, line := range lines {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 10 && fields[9] == inode {
				ev.Proto = f.proto
				return
			}
		}
	}
}
