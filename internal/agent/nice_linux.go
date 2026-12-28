//go:build linux

package agent

import "syscall"

// setAgentLowPriority 在 Linux 上将 Agent 自身调整为低调度优先级（nice=10），
// 使用 best-effort 策略：失败时忽略，绝不因权限不足影响 Agent 启动。
func setAgentLowPriority() int {
	const nice = 10
	if err := syscall.Setpriority(syscall.PRIO_PROCESS, 0, nice); err != nil {
		return 0
	}
	return nice
}
