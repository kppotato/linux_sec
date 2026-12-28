package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/config"
	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
	"mtime.com/linux_Sentinel_Sec/internal/scan"
)

func TestCollectOnce(t *testing.T) {
	dir := t.TempDir()
	write := func(logical, content string) {
		p := filepath.Join(dir, filepath.FromSlash(logical))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/hostname", "db-prod-01\n")
	write("etc/os-release", "PRETTY_NAME=\"Debian 12\"\n")
	write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndb:x:1000:1000::/home/db:/bin/bash\n")
	write("etc/shadow", "root:$6$salt$hash:19000:0:99999:7:::\ndb:$6$salt$hash:19000:0:99999:7:::\n")
	write("proc/sys/kernel/osrelease", "6.1.0-18-amd64\n")
	write("proc/meminfo", "MemTotal:        8192000 kB\nMemAvailable:    4096000 kB\n")
	write("proc/uptime", "12345.67 23456.78\n")
	write("proc/loadavg", "0.42 0.31 0.25 1/200 12345\n")
	write("proc/1/cgroup", "0::/\n")
	write("proc/3306/comm", "tidb-server\n")
	write("proc/3306/cmdline", "/usr/local/bin/tidb-server\x00-P\x004000\x00")
	write("proc/3306/status", "Name:\ttidb-server\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\n")
	write("proc/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0FA0 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 20001 1 0 100 0 0 10 0\n")

	cfg := config.Default()
	rep := collectOnce(fsutil.NewRoot(dir), cfg, "db-prod-01-abc", "manual", []string{"role=tidb"}, false, false, nil)
	if rep.AgentID != "db-prod-01-abc" || rep.ReportID == "" {
		t.Fatalf("报告元信息错误: %+v", rep)
	}
	if rep.System.Hostname != "db-prod-01" || rep.System.OS != "Debian 12" {
		t.Fatalf("系统信息采集错误: %+v", rep.System)
	}
	if rep.System.MemTotalMB != 8000 || rep.System.MemUsedMB != 4000 {
		t.Fatalf("内存计算错误: total=%d used=%d", rep.System.MemTotalMB, rep.System.MemUsedMB)
	}
	found := false
	for _, r := range rep.System.Roles {
		if r == "database:tidb" {
			found = true
		}
	}
	if !found {
		t.Fatalf("未识别 TiDB 角色: %v", rep.System.Roles)
	}
	if rep.Report == nil || rep.Report.Meta.Hostname != "db-prod-01" {
		t.Fatalf("巡检报告缺失")
	}
}

func TestPushAndSpool(t *testing.T) {
	var got model.AgentReport
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/report" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	opt := Options{Server: srv.URL, Token: "tok", Timeout: 5 * time.Second}
	rep := &model.AgentReport{ReportID: "a-1", AgentID: "a", SentAt: time.Now(), System: model.SystemInfo{Hostname: "h1"}}
	if err := pushReport(context.Background(), opt, rep); err != nil {
		t.Fatalf("上报失败: %v", err)
	}
	if got.AgentID != "a" || got.ReportID != "a-1" {
		t.Fatalf("服务端收到内容错误: %+v", got)
	}

	// 错误 token -> 失败并进入暂存队列。
	spool := filepath.Join(t.TempDir(), "spool")
	badOpt := Options{Server: srv.URL, Token: "wrong", Timeout: 5 * time.Second, SpoolDir: spool}
	if err := pushReport(context.Background(), badOpt, rep); err == nil {
		t.Fatal("错误 token 应上报失败")
	}
	path, err := spoolReport(spool, rep)
	if err != nil || path == "" {
		t.Fatalf("暂存失败: %v", err)
	}
	// 正确 token 后补发成功。
	goodOpt := Options{Server: srv.URL, Token: "tok", Timeout: 5 * time.Second, SpoolDir: spool}
	if n := drainSpool(context.Background(), goodOpt, 0); n != 1 {
		t.Fatalf("补发数量应为 1，实际 %d", n)
	}
	if entries, _ := os.ReadDir(spool); len(entries) != 0 {
		t.Fatalf("补发后暂存队列应清空，剩余 %d", len(entries))
	}
}

func TestAgentIDPersist(t *testing.T) {
	dir := t.TempDir()
	if id := loadAgentID(dir); id != "" {
		t.Fatalf("初始应为空，实际 %q", id)
	}
	if err := saveAgentID(dir, "web-01-abc"); err != nil {
		t.Fatal(err)
	}
	if id := loadAgentID(dir); id != "web-01-abc" {
		t.Fatalf("读取 ID 错误: %q", id)
	}
	if got := sanitizeID("Web_Prod 01"); got != "web_prod-01" {
		t.Fatalf("sanitizeID 错误: %q", got)
	}
}

var _ = scan.Version
