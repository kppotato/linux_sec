//go:build windows

package sysinfo

// localIPs Windows 下不采集网卡地址。
func localIPs() []string { return nil }
