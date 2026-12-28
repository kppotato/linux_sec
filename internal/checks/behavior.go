package checks

import (
	"fmt"

	"mtime.com/linux_Sentinel_Sec/internal/behavior"
)

func init() {
	Register(Check{
		Name:   "behavior",
		Prefix: "BEH",
		Title:  "行为与进程树（服务进程派生 Shell / 异常子进程）",
		Run:    runBehaviorCheck,
	})
}

// runBehaviorCheck 构建当前进程树并检查父子链异常：
// Web/数据库服务进程派生 Shell、下载/网络工具、解释器内联代码等。
func runBehaviorCheck(ctx *Context) {
	if !ctx.Root.Exists("/proc") {
		ctx.Note("behavior", "未发现 /proc，跳过进程树行为检查（离线根目录模式）")
		return
	}
	snap := behavior.Collect(ctx.Root, 0)
	if snap == nil || len(snap.Procs) == 0 {
		ctx.Note("behavior", "未读取到进程信息，跳过进程树行为检查")
		return
	}
	events := behavior.Evaluate(snap)
	for _, ev := range events {
		ctx.AddMITRE("behavior", ev.Severity, ev.Title, ev.Target, ev.Detail, ev.Advice, ev.MITRE)
	}
	ctx.Note("behavior", fmt.Sprintf("进程树: %d 个进程，父子链异常: %d 条", len(snap.Procs), len(events)))
}
