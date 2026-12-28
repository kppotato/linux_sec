//go:build !windows

package sysinfo

import (
	"syscall"
	"time"
)

func nowAdd(sec int64) string {
	return time.Now().Add(-time.Duration(sec) * time.Second).Format(time.RFC3339)
}

// diskUsage 返回根分区总容量与已用容量（GB）。
func diskUsage() (totalGB, usedGB float64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil {
		return 0, 0
	}
	bsize := float64(st.Bsize)
	total := float64(st.Blocks) * bsize / (1 << 30)
	free := float64(st.Bavail) * bsize / (1 << 30)
	used := total - free
	if used < 0 {
		used = 0
	}
	return round2(total), round2(used)
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
