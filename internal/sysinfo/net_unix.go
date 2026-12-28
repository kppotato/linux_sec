//go:build !windows

package sysinfo

import (
	"net"
	"strings"
)

// localIPs 返回本机非回环 IPv4 地址。
func localIPs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP.IsLoopback() {
			continue
		}
		if v4 := ipNet.IP.To4(); v4 != nil {
			out = append(out, v4.String())
		}
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

var _ = strings.Join
