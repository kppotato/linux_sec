package containers

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

func writeTB(tb testing.TB, dir, logical, content string) {
	tb.Helper()
	p := filepath.Join(dir, filepath.FromSlash(logical))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		tb.Fatal(err)
	}
}

// buildScaleFixture 生成 n 个容器（每容器 3 个进程、5 条连接、5 条挂载），
// 用于评估宿主机 Agent 在多容器场景下的采集耗时与上报体积。
func buildScaleFixture(tb testing.TB, n int) *fsutil.Root {
	tb.Helper()
	dir := tb.TempDir()
	writeTB(tb, dir, "proc/1/cgroup", "0::/init.scope\n")
	writeTB(tb, dir, "proc/1/comm", "systemd\n")

	const hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("%064x", i+1)
		cg := "0::/system.slice/docker-" + id + ".scope\n"
		basePID := 3000 + i*10
		for j := 0; j < 3; j++ {
			pid := basePID + j
			pd := fmt.Sprintf("proc/%d/", pid)
			writeTB(tb, dir, pd+"cgroup", cg)
			writeTB(tb, dir, pd+"comm", fmt.Sprintf("app-%d\n", i))
			writeTB(tb, dir, pd+"status", "Name:\tapp\nUid:\t0\t0\t0\t0\nCapEff:\t00000000a80425fb\n")
			if j == 0 {
				writeTB(tb, dir, pd+"environ", "PATH=/usr/bin\x00DB_PASSWORD=x\x00TOKEN=y\x00")
				writeTB(tb, dir, pd+"root/etc/hostname", fmt.Sprintf("c-%d\n", i))
				writeTB(tb, dir, pd+"mountinfo", "100 50 0:30 / / rw,relatime - overlay overlay rw\n"+
					"101 100 8:1 /data /host/data rw,relatime - ext4 /dev/sda1 rw\n"+
					"102 100 8:2 /log /var/log/app rw,relatime - ext4 /dev/sdb1 rw\n")
				// 5 条连接：1 监听 + 4 条 ESTABLISHED。
				tcp := hdr +
					"   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 9001 1 0 100 0 0 10 0\n" +
					"   1: 0A00000A:1F90 0A00000B:0CEA 01 00000000:00000000 00:00000000 00000000 0 0 9002 1 0 100 0 0 10 0\n" +
					"   2: 0A00000A:1F90 0A00000C:0CEA 01 00000000:00000000 00:00000000 00000000 0 0 9003 1 0 100 0 0 10 0\n" +
					"   3: 0A00000A:1F90 0A00000D:0CEA 01 00000000:00000000 00:00000000 00000000 0 0 9004 1 0 100 0 0 10 0\n" +
					"   4: 0A00000A:1F90 0A00000E:0CEA 01 00000000:00000000 00:00000000 00000000 0 0 9005 1 0 100 0 0 10 0\n"
				writeTB(tb, dir, pd+"net/tcp", tcp)
			}
			// 10 个普通 fd 文件（Linux 上为符号链接，Windows 测试环境下退化为普通文件，
			// 用于覆盖 readlink 调用次数与失败分支）。
			for k := 0; k < 10; k++ {
				writeTB(tb, dir, fmt.Sprintf("%sfd/%d", pd, k), "")
			}
		}
	}
	return fsutil.NewRoot(dir)
}

func TestDiscoverScale(t *testing.T) {
	const n = 50
	root := buildScaleFixture(t, n)
	start := time.Now()
	cs := Discover(root, Options{DisableDockerAPI: true})
	elapsed := time.Since(start)
	if len(cs) != n {
		t.Fatalf("应发现 %d 个容器，实际 %d", n, len(cs))
	}
	raw, err := json.Marshal(cs)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("容器数=%d 采集耗时=%s 单容器平均=%s 序列化体积=%d bytes 单容器平均=%d bytes",
		n, elapsed, elapsed/time.Duration(n), len(raw), len(raw)/n)
	if len(raw)/n > 8*1024 {
		t.Errorf("单容器序列化体积过大: %d bytes/容器", len(raw)/n)
	}
}

func BenchmarkDiscover50(b *testing.B) {
	root := buildScaleFixture(b, 50)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if cs := Discover(root, Options{DisableDockerAPI: true}); len(cs) != 50 {
			b.Fatalf("got %d", len(cs))
		}
	}
}
