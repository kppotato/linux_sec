package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSpoolDiskCapKeepsHighRisk(t *testing.T) {
	dir := t.TempDir()
	before := SpoolDropped()
	payload := []byte(strings.Repeat("x", 8<<10))
	// 容量 25KB，考虑元数据封装开销，普通事件写满 3 个后第 4 个应被拒绝。
	limit := int64(25 << 10)
	for i := 0; i < 3; i++ {
		if _, err := spoolWrite(dir, "", payload, false, limit); err != nil {
			t.Fatalf("普通事件写入失败: %v", err)
		}
	}
	oversized := []byte(strings.Repeat("z", int(limit)+1))
	if _, err := spoolWrite(dir, "", oversized, false, limit); !errors.Is(err, errSpoolFull) {
		t.Fatalf("超容量普通事件应返回 errSpoolFull: %v", err)
	}
	// 高危事件应能淘汰普通旧文件并写入成功。
	path, err := spoolWrite(dir, "incident-", payload, true, limit)
	if err != nil {
		t.Fatalf("高危事件应优先保留: %v", err)
	}
	if filepath.Base(path)[:9] != "incident-" {
		t.Fatalf("高危事件文件名前缀错误: %s", path)
	}
	if SpoolDropped() <= before {
		t.Fatalf("应记录容量保护丢弃/淘汰计数")
	}
	// 单文件超 256KB 必须拒绝。
	if _, err := spoolWrite(dir, "incident-", []byte(strings.Repeat("y", int(DefaultSpoolMaxFileBytes)+1)), true, limit); !errors.Is(err, errSpoolTooBig) {
		t.Fatalf("超大单文件应被拒绝: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("spool 目录应仍保留高危事件: entries=%v err=%v", entries, err)
	}
}
