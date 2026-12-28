//go:build !linux

package agent

// setAgentLowPriority 非 Linux 平台不支持 nice 调整。
func setAgentLowPriority() int { return 0 }
