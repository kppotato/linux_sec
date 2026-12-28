package behavior

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/containers"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// 服务进程自身行为监测：周期性读取服务角色进程的 /proc/<pid>/{maps,fd,fdinfo,status}，
// 与上一次快照 diff，发现异常动态库/模块加载、可执行匿名内存映射（内存马）、身份变化、
// 写模式打开敏感文件等"不产生子进程"的自身异常行为。

const (
	procStateMaxFDs      = 512
	procStateMaxMapsSize = 1 << 20
)

// ProcStateWatcher 维护服务进程自身状态快照，diff 产生行为事件。
type ProcStateWatcher struct {
	mu   sync.Mutex
	prev map[string]*model.ProcState // ProcessKey.Key() -> 上次快照
}

// NewProcStateWatcher 创建服务进程自身状态监测器。
func NewProcStateWatcher() *ProcStateWatcher {
	return &ProcStateWatcher{prev: map[string]*model.ProcState{}}
}

// Observe 采集一轮服务进程状态并 diff，返回产生的事件。
func (w *ProcStateWatcher) Observe(root *fsutil.Root, hostID string, now time.Time) []model.BehaviorEvent {
	if w == nil || root == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	states := collectProcStates(root, now)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.prev == nil {
		w.prev = map[string]*model.ProcState{}
	}

	var out []model.BehaviorEvent
	seen := map[string]bool{}
	for key, st := range states {
		seen[key] = true
		old, had := w.prev[key]
		w.prev[key] = st
		if !had {
			// 首次观察：只对"当前就存在可执行匿名映射"立即告警，其余作为基线。
			if len(st.AnonExec) > 0 {
				out = append(out, selfEvent("BEH-024", st, hostID, now,
					"服务进程存在可执行匿名内存映射（疑似内存马/无文件加载）",
					"可执行匿名映射: "+strings.Join(st.AnonExec, ", "), "T1027"))
			}
			continue
		}
		if old.UID != st.UID || old.EUID != st.EUID || old.CapEff != st.CapEff {
			out = append(out, selfEvent("BEH-025", st, hostID, now,
				"服务进程身份/权限运行期发生变化",
				fmt.Sprintf("uid %d→%d, euid %d→%d, capEff %s→%s", old.UID, st.UID, old.EUID, st.EUID, old.CapEff, st.CapEff), "T1068"))
		}
		prevMaps := toSet(old.MappedFiles)
		for _, m := range st.MappedFiles {
			if prevMaps[m] || !isSuspiciousLibPath(m) {
				continue
			}
			if isDBServer(st.Comm) && isDBPluginPath(m) {
				out = append(out, selfEvent("BEH-026", st, hostID, now,
					"数据库/缓存进程加载异常模块（UDF/插件/模块）",
					"新增加载模块: "+m, "T1505"))
			} else {
				out = append(out, selfEvent("BEH-023", st, hostID, now,
					"服务进程加载异常动态库/模块",
					"新增动态库: "+m, "T1574"))
			}
		}
		prevAnon := toSet(old.AnonExec)
		var newAnon []string
		for _, a := range st.AnonExec {
			if !prevAnon[a] {
				newAnon = append(newAnon, a)
			}
		}
		if len(newAnon) > 0 {
			out = append(out, selfEvent("BEH-024", st, hostID, now,
				"服务进程新增可执行匿名内存映射（疑似内存马/无文件加载）",
				"新增可执行匿名映射: "+strings.Join(newAnon, ", "), "T1027"))
		}
		prevOpen := toSet(old.OpenWrite)
		for _, f := range st.OpenWrite {
			if prevOpen[f] {
				continue
			}
			if classifyPath(f) != "" {
				out = append(out, selfEvent("BEH-021", st, hostID, now,
					"服务进程写模式打开敏感文件",
					"以写模式打开: "+f, "T1098"))
			}
		}
	}
	// 清理已退出进程的基线。
	for key := range w.prev {
		if !seen[key] {
			delete(w.prev, key)
		}
	}
	return out
}

func selfEvent(rule string, st *model.ProcState, hostID string, now time.Time, title, detail, mitre string) model.BehaviorEvent {
	proc := st.Proc
	e := model.BehaviorEvent{
		Time:      now,
		Rule:      rule,
		Severity:  severityForRule(rule),
		Title:     title,
		Target:    fmt.Sprintf("pid=%d %s", proc.PID, st.Comm),
		Detail:    detail,
		Advice:    "确认该变化是否由合法发布/运维操作引起；非预期时立即隔离主机并保留进程内存与模块样本",
		MITRE:     mitre,
		Container: st.Container,
		Proc:      &proc,
		Comm:      st.Comm,
		Source:    "proc-state",
		Evidence: []model.Evidence{
			{Kind: "identity", Value: fmt.Sprintf("uid=%d euid=%d exe=%s", st.UID, st.EUID, st.Exe)},
		},
	}
	attachContext(&e, hostID, nil)
	return e
}

func severityForRule(rule string) model.Severity {
	switch rule {
	case "BEH-024", "BEH-026", "BEH-027", "BEH-014", "BEH-018":
		return model.Critical
	case "BEH-021", "BEH-022", "BEH-023", "BEH-028", "BEH-030":
		return model.High
	default:
		return model.Medium
	}
}

// collectProcStates 扫描 /proc，只对服务角色进程构建状态快照。
func collectProcStates(root *fsutil.Root, now time.Time) map[string]*model.ProcState {
	out := map[string]*model.ProcState{}
	entries, err := root.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		st, ok := collectProcState(root, pid, now)
		if !ok {
			continue
		}
		out[st.Proc.Key()] = st
	}
	return out
}

func collectProcState(root *fsutil.Root, pid int, now time.Time) (*model.ProcState, bool) {
	base := "/proc/" + strconv.Itoa(pid)
	comm, _ := root.ReadString(base + "/comm")
	comm = strings.TrimSpace(comm)
	if !IsServiceProc(comm) {
		return nil, false
	}
	st := &model.ProcState{
		Proc:       model.ProcessKey{PID: pid},
		Comm:       comm,
		ObservedAt: now,
	}
	if s, err := root.ReadString(base + "/stat"); err == nil {
		if c, _, _, _, start, ok := parseStatFields(s); ok {
			st.Proc.StartTime = start
			if st.Comm == "" {
				st.Comm = c
			}
		}
	}
	if lines, err := root.ReadLines(base + "/status"); err == nil {
		for _, l := range lines {
			switch {
			case strings.HasPrefix(l, "Uid:"):
				fs := strings.Fields(strings.TrimPrefix(l, "Uid:"))
				if len(fs) > 0 {
					st.UID, _ = strconv.Atoi(fs[0])
				}
				if len(fs) > 1 {
					st.EUID, _ = strconv.Atoi(fs[1])
				}
			case strings.HasPrefix(l, "CapEff:"):
				st.CapEff = strings.TrimSpace(strings.TrimPrefix(l, "CapEff:"))
			}
		}
	}
	if target, err := os.Readlink(root.Path(base + "/exe")); err == nil {
		st.Exe = target
	}
	if target, err := os.Readlink(root.Path(base + "/cwd")); err == nil {
		st.Cwd = target
	}
	st.MappedFiles, st.AnonExec = readProcMaps(root, base+"/maps")
	st.OpenWrite = readProcOpenWrite(root, base)
	st.Container = containers.ResolveContainer(root, pid)
	return st, true
}

// readProcMaps 解析 /proc/<pid>/maps，返回带路径的映射文件与可执行匿名映射。
func readProcMaps(root *fsutil.Root, mapsPath string) (mapped, anonExec []string) {
	content, err := root.ReadString(mapsPath)
	if err != nil || content == "" {
		return nil, nil
	}
	if len(content) > procStateMaxMapsSize {
		content = content[:procStateMaxMapsSize]
	}
	seenMap := map[string]bool{}
	seenAnon := map[string]bool{}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		perms := fields[1]
		file := ""
		if len(fields) >= 6 {
			file = strings.Join(fields[5:], " ")
		}
		if file != "" {
			if strings.HasPrefix(file, "[") {
				continue // [heap] [stack] [vdso] 等
			}
			if strings.Contains(file, "memfd:") {
				if !seenAnon[file] {
					seenAnon[file] = true
					anonExec = append(anonExec, file)
				}
				continue
			}
			if !seenMap[file] {
				seenMap[file] = true
				mapped = append(mapped, file)
			}
			continue
		}
		if strings.Contains(perms, "x") {
			key := fields[0] + " " + perms
			if !seenAnon[key] {
				seenAnon[key] = true
				anonExec = append(anonExec, key)
			}
		}
	}
	sort.Strings(mapped)
	sort.Strings(anonExec)
	return mapped, anonExec
}

// readProcOpenWrite 找出服务进程以写模式打开且位于敏感/业务目录的文件。
func readProcOpenWrite(root *fsutil.Root, base string) []string {
	fds, err := root.ReadDir(base + "/fd")
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for i, fd := range fds {
		if i >= procStateMaxFDs {
			break
		}
		link, err := os.Readlink(root.Path(base + "/fd/" + fd.Name()))
		if err != nil || !strings.HasPrefix(link, "/") {
			continue
		}
		if classifyPath(link) == "" {
			continue
		}
		flagsStr := ""
		if info, err := root.ReadString(base + "/fdinfo/" + fd.Name()); err == nil {
			for _, l := range strings.Split(info, "\n") {
				if strings.HasPrefix(l, "flags:") {
					flagsStr = strings.TrimSpace(strings.TrimPrefix(l, "flags:"))
					break
				}
			}
		}
		flags, _ := strconv.ParseUint(flagsStr, 8, 64)
		if flagsStr == "" || flags&3 == 0 { // 非写模式（O_WRONLY=1 / O_RDWR=2）
			continue
		}
		if !seen[link] {
			seen[link] = true
			out = append(out, link)
		}
	}
	sort.Strings(out)
	return out
}

func isSuspiciousLibPath(p string) bool {
	if !strings.Contains(p, ".so") && !strings.Contains(p, ".jar") {
		return false
	}
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/", "/var/lib/", "/opt/", "/srv/", "/data/", "/usr/lib/mysql/plugin/", "/usr/lib64/mysql/plugin/", "/usr/lib/redis/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

func isDBPluginPath(p string) bool {
	for _, d := range []string{"/usr/lib/mysql/plugin/", "/usr/lib64/mysql/plugin/", "/usr/lib/redis/", "/var/lib/mysql/", "/var/lib/redis/", "/var/lib/postgresql/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

func toSet(list []string) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, s := range list {
		m[s] = true
	}
	return m
}
