package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPerformanceConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := `# 性能保护与自适应降级
performance_enabled: false
max_proc_scan_ms: 80
max_proc_scan: 1000
pressure_rss_mb: 90
critical_rss_mb: 160
max_spool_per_round: 32
max_workers: 4
dedup_window_min: 3
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Performance
	if p.Enabled || p.MaxProcScanMS != 80 || p.MaxProcScan != 1000 || p.PressureRSSMB != 90 || p.CriticalRSSMB != 160 || p.MaxSpoolPerRound != 32 || p.MaxWorkers != 4 {
		t.Fatalf("性能配置解析错误: %+v", p)
	}
	if cfg.Behavior.DedupWindowMin != 3 {
		t.Fatalf("行为配置应同时生效: %+v", cfg.Behavior)
	}
	def := Default()
	if !def.Performance.Enabled || def.Performance.MaxProcScanMS != 150 || def.Performance.MaxSpoolPerRound != 64 || def.Performance.MaxWorkers != 2 {
		t.Fatalf("默认性能保护配置不正确: %+v", def.Performance)
	}
}
