//go:build windows

package sysinfo

import "time"

func nowAdd(sec int64) string {
	return time.Now().Add(-time.Duration(sec) * time.Second).Format(time.RFC3339)
}

// diskUsage Windows 下不采集。
func diskUsage() (float64, float64) { return 0, 0 }
