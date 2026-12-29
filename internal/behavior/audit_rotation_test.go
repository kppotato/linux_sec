package behavior

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// auditExecBlock 生成固定长度的完整 exec 审计事件（SYSCALL + EXECVE + EOE）。
// seq/pid 均按固定宽度格式化，保证每个事件块字节数一致，便于把 MaxBytesPerPoll
// 设为块大小的整数倍，使每次 Poll 恰好落在事件边界上。
func auditExecBlock(seq, pid int) string {
	return fmt.Sprintf("type=SYSCALL msg=audit(1700000300.000:%06d): arch=c000003e syscall=59 success=yes exit=0 a0=0 ppid=1 pid=%05d uid=0 gid=0 euid=0 exe=\"/usr/bin/id\" key=\"sentinel_exec\"\n", seq, pid) +
		fmt.Sprintf("type=EXECVE msg=audit(1700000300.000:%06d): argc=1 a0=\"id\"\n", seq) +
		fmt.Sprintf("type=EOE msg=audit(1700000300.000:%06d):\n", seq)
}

func auditExecBlocks(seqStart, pidStart, n int) string {
	var s string
	for i := 0; i < n; i++ {
		s += auditExecBlock(seqStart+i, pidStart+i)
	}
	return s
}

func execPIDs(execs []model.ExecEvent) []int {
	out := make([]int, 0, len(execs))
	for _, e := range execs {
		out = append(out, e.Proc.PID)
	}
	return out
}

// sortedPIDs 对 PID 集合排序，便于跨轮收集后比较。
func sortedPIDs(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func readAuditCursorFile(t *testing.T, statePath string) auditCursor {
	t.Helper()
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("读取游标文件失败: %v", err)
	}
	var c auditCursor
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatalf("解析游标文件失败: %v", err)
	}
	return c
}

func requireRotationSupport(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows 下无稳定 inode/device 语义，轮转测试在 Linux 上验证")
	}
}

// TestAuditRotationOldTailMultiPollBeforeNewFile 验证 P0-4：
// 旧文件尾部大于 MaxBytesPerPoll 时必须多轮 Poll 逐块补读，全部消费完之前不得读取新文件。
func TestAuditRotationOldTailMultiPollBeforeNewFile(t *testing.T) {
	requireRotationSupport(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	statePath := filepath.Join(dir, "audit-cursor.json")

	block := auditExecBlock(1, 100)
	blockLen := int64(len(block))
	cfg := DefaultAuditAssemblyConfig()
	// 每轮最多读 2 个事件块：6 个旧事件至少需要 3 轮才能读完。
	cfg.MaxBytesPerPoll = blockLen * 2

	// 初始文件（1 个事件），首次 Poll 只建立末尾游标，不回放历史。
	if err := os.WriteFile(logPath, []byte(block), 0o600); err != nil {
		t.Fatal(err)
	}
	tl := NewPersistentAuditTailerWithConfig(logPath, statePath, cfg)
	if execs, _, _, err := tl.Poll(); err != nil || len(execs) != 0 {
		t.Fatalf("首次 Poll 不应回放历史事件: execs=%v err=%v", execPIDs(execs), err)
	}
	if err := tl.Commit(); err != nil {
		t.Fatal(err)
	}
	seedSize := blockLen

	// 向活动文件追加 6 个旧事件（轮转前尚未读取）。
	oldContent := auditExecBlocks(2, 101, 6)
	if err := os.WriteFile(logPath, []byte(block+oldContent), 0o600); err != nil {
		t.Fatal(err)
	}
	oldSize := seedSize + int64(len(oldContent))

	// 轮转：旧文件改名，新文件写入 3 个新事件（PID 201..203）。
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	newContent := auditExecBlocks(20, 201, 3)
	if err := os.WriteFile(logPath, []byte(newContent), 0o600); err != nil {
		t.Fatal(err)
	}

	var got []int
	oldRounds := 0
	// 第一轮：检测轮转，读取旧文件第 1 块（2 个事件），绝不能返回新文件事件。
	execs, _, _, err := tl.Poll()
	if err != nil {
		t.Fatal(err)
	}
	pids := execPIDs(execs)
	if len(pids) != 2 || pids[0] != 101 || pids[1] != 102 {
		t.Fatalf("第一轮应只读取旧文件前 2 个事件: %v", pids)
	}
	for _, p := range pids {
		if p >= 200 {
			t.Fatalf("旧文件未读完前不得读取新文件事件: pid=%d", p)
		}
	}
	if tl.ReadOffset() != seedSize+2*blockLen {
		t.Fatalf("轮转旧文件读取偏移应为 %d: got %d", seedSize+2*blockLen, tl.ReadOffset())
	}
	if tl.CommittedOffset() != seedSize {
		t.Fatalf("未 Commit 前旧文件已确认偏移应保持 %d: got %d", seedSize, tl.CommittedOffset())
	}
	if err := tl.Commit(); err != nil {
		t.Fatal(err)
	}
	// 游标持久化必须包含未读完的旧文件（inode/路径/偏移/大小）。
	cur := readAuditCursorFile(t, statePath)
	if len(cur.Rotations) != 1 {
		t.Fatalf("游标应持久化未读完的轮转旧文件: %+v", cur)
	}
	rc := cur.Rotations[0]
	if rc.Ino == 0 || rc.Path != logPath+".1" || rc.Offset != seedSize+2*blockLen || rc.Size != oldSize {
		t.Fatalf("轮转旧文件游标字段错误: %+v", rc)
	}
	got = append(got, pids...)
	oldRounds = 1

	// 继续多轮 Poll，直到旧文件 6 个事件全部消费；期间不得出现新文件事件。
	for round := 2; round <= 10; round++ {
		execs, _, _, err = tl.Poll()
		if err != nil {
			t.Fatal(err)
		}
		pids = execPIDs(execs)
		if len(pids) == 0 {
			break
		}
		sawNew := false
		for _, p := range pids {
			if p >= 200 {
				sawNew = true
			}
		}
		if len(got) < 6 && sawNew {
			t.Fatalf("第 %d 轮旧文件尚未读完（已有 %d 个事件）却返回了新文件事件: %v", round, len(got), pids)
		}
		if err := tl.Commit(); err != nil {
			t.Fatal(err)
		}
		if sawNew {
			got = append(got, pids...)
			break
		}
		got = append(got, pids...)
		oldRounds++
	}
	if oldRounds < 3 {
		t.Fatalf("旧文件尾部大于 MaxBytesPerPoll 应至少需要 3 轮读取: rounds=%d got=%v", oldRounds, got)
	}
	// 旧文件全部事件必须按序到达。
	if len(got) < 6 {
		t.Fatalf("旧文件事件未全部读取: %v", got)
	}
	for i := 0; i < 6; i++ {
		if got[i] != 101+i {
			t.Fatalf("旧文件事件顺序/完整性错误: got=%v", got)
		}
	}
	// 再轮询直到新文件 3 个事件全部到达。
	seen := map[int]bool{}
	for _, p := range got {
		seen[p] = true
	}
	for round := 0; round < 10; round++ {
		execs, _, _, err = tl.Poll()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range execPIDs(execs) {
			seen[p] = true
		}
		if err := tl.Commit(); err != nil {
			t.Fatal(err)
		}
		if seen[201] && seen[202] && seen[203] {
			break
		}
	}
	for _, p := range []int{101, 102, 103, 104, 105, 106, 201, 202, 203} {
		if !seen[p] {
			t.Fatalf("缺少事件 pid=%d，已收集 %v", p, sortedPIDs(seen))
		}
	}
	// 全部读完后游标不应再残留未完成的轮转队列，也不应产生缺口。
	cur = readAuditCursorFile(t, statePath)
	if len(cur.Rotations) != 0 {
		t.Fatalf("旧文件读完后游标不应保留 rotations: %+v", cur)
	}
	if tl.GapEvents() != 0 || tl.LostBytes() != 0 {
		t.Fatalf("正常轮转不应记录缺口: gap=%d lost=%d", tl.GapEvents(), tl.LostBytes())
	}
	// 不应重复输出。
	if execs, _, _, err = tl.Poll(); err != nil || len(execs) != 0 {
		t.Fatalf("全部消费后不应重复输出: %v err=%v", execPIDs(execs), err)
	}
}

// TestAuditRotationWhileAgentStopped 验证停机期间发生轮转（旧文件尾部未读完）时重启可补采。
func TestAuditRotationWhileAgentStopped(t *testing.T) {
	requireRotationSupport(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	statePath := filepath.Join(dir, "audit-cursor.json")

	cfg := DefaultAuditAssemblyConfig()
	block := auditExecBlock(1, 100)
	if err := os.WriteFile(logPath, []byte(block), 0o600); err != nil {
		t.Fatal(err)
	}
	tl1 := NewPersistentAuditTailerWithConfig(logPath, statePath, cfg)
	if _, _, _, err := tl1.Poll(); err != nil {
		t.Fatal(err)
	}
	if err := tl1.Commit(); err != nil {
		t.Fatal(err)
	}

	// Agent 停止读取后，旧文件继续写入 4 个事件（未 Poll、未 Commit）。
	if err := os.WriteFile(logPath, []byte(block+auditExecBlocks(2, 101, 4)), 0o600); err != nil {
		t.Fatal(err)
	}
	// 停机期间轮转：旧文件 → .1，新文件写入 3 个新事件。
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte(auditExecBlocks(20, 201, 3)), 0o600); err != nil {
		t.Fatal(err)
	}

	// 重启：新 tailer 从持久化游标恢复，应先把旧文件尾部补读完整，再读新文件。
	tl2 := NewPersistentAuditTailerWithConfig(logPath, statePath, cfg)
	var got []int
	for round := 0; round < 10; round++ {
		execs, _, _, err := tl2.Poll()
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, execPIDs(execs)...)
		if err := tl2.Commit(); err != nil {
			t.Fatal(err)
		}
		if len(got) >= 7 {
			break
		}
	}
	if len(got) != 7 {
		t.Fatalf("停机期间轮转后应补采 4 旧 + 3 新共 7 个事件: got=%v", got)
	}
	for i := 0; i < 4; i++ {
		if got[i] != 101+i {
			t.Fatalf("旧文件事件应先于新文件且不丢失: got=%v", got)
		}
	}
	for i := 0; i < 3; i++ {
		if got[4+i] != 201+i {
			t.Fatalf("新文件事件应在旧文件之后补采: got=%v", got)
		}
	}
	if tl2.GapEvents() != 0 || tl2.LostBytes() != 0 {
		t.Fatalf("停机轮转不应产生缺口: gap=%d lost=%d", tl2.GapEvents(), tl2.LostBytes())
	}
}

// TestAuditRotationMultipleRotations 验证连续多次轮转（旧 inode 文件被改名为 .2）时
// 中间轮转文件不丢失，且按从旧到新顺序补读。
func TestAuditRotationMultipleRotations(t *testing.T) {
	requireRotationSupport(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	statePath := filepath.Join(dir, "audit-cursor.json")

	block := auditExecBlock(1, 100)
	blockLen := int64(len(block))
	cfg := DefaultAuditAssemblyConfig()
	cfg.MaxBytesPerPoll = blockLen * 2

	if err := os.WriteFile(logPath, []byte(block), 0o600); err != nil {
		t.Fatal(err)
	}
	tl := NewPersistentAuditTailerWithConfig(logPath, statePath, cfg)
	if _, _, _, err := tl.Poll(); err != nil {
		t.Fatal(err)
	}
	if err := tl.Commit(); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	// 轮转 1：audit.log（A 事件 101..102）→ audit.log.1，新 audit.log 写入 B 事件 201..202。
	if err := os.WriteFile(logPath, []byte(block+auditExecBlocks(2, 101, 2)), 0o600); err != nil {
		t.Fatal(err)
	}
	tA := now.Add(-3 * time.Second)
	if err := os.Chtimes(logPath, tA, tA); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte(auditExecBlocks(10, 201, 2)), 0o600); err != nil {
		t.Fatal(err)
	}
	tB := now.Add(-2 * time.Second)
	if err := os.Chtimes(logPath, tB, tB); err != nil {
		t.Fatal(err)
	}

	// 轮转 2：audit.log.1（A）→ audit.log.2，audit.log（B）→ audit.log.1，
	// 新 audit.log 写入 C 事件 301..302。Agent 期间未 Poll，应一次识别出连续轮转。
	if err := os.Rename(logPath+".1", logPath+".2"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte(auditExecBlocks(20, 301, 2)), 0o600); err != nil {
		t.Fatal(err)
	}

	var got []int
	for round := 0; round < 10; round++ {
		execs, _, _, err := tl.Poll()
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, execPIDs(execs)...)
		if err := tl.Commit(); err != nil {
			t.Fatal(err)
		}
		if len(got) >= 6 {
			break
		}
	}
	if len(got) != 6 {
		t.Fatalf("连续轮转后应补采 A/B/C 共 6 个事件: got=%v", got)
	}
	// 顺序必须为 A(101,102) → B(201,202) → C(301,302)。
	want := []int{101, 102, 201, 202, 301, 302}
	for i, p := range want {
		if got[i] != p {
			t.Fatalf("连续轮转事件顺序错误: want=%v got=%v", want, got)
		}
	}
	if tl.GapEvents() != 0 || tl.LostBytes() != 0 {
		t.Fatalf("连续轮转不应产生缺口: gap=%d lost=%d", tl.GapEvents(), tl.LostBytes())
	}
}

// TestAuditRotationOldFileDeletedRecordsGap 验证旧文件被提前删除时必须记录缺口和丢失字节，
// 不能把未读完误判为正常完成，同时新文件仍可继续采集。
func TestAuditRotationOldFileDeletedRecordsGap(t *testing.T) {
	requireRotationSupport(t)

	t.Run("轮转后旧文件已不存在", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "audit.log")
		statePath := filepath.Join(dir, "audit-cursor.json")
		block := auditExecBlock(1, 100)
		blockLen := int64(len(block))
		cfg := DefaultAuditAssemblyConfig()
		cfg.MaxBytesPerPoll = blockLen * 2

		if err := os.WriteFile(logPath, []byte(block), 0o600); err != nil {
			t.Fatal(err)
		}
		tl := NewPersistentAuditTailerWithConfig(logPath, statePath, cfg)
		if _, _, _, err := tl.Poll(); err != nil {
			t.Fatal(err)
		}
		if err := tl.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(logPath, []byte(block+auditExecBlocks(2, 101, 4)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(logPath, logPath+".1"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(logPath, []byte(auditExecBlocks(20, 201, 2)), 0o600); err != nil {
			t.Fatal(err)
		}
		// 轮转旧文件在 Agent 读取前被删除。
		if err := os.Remove(logPath + ".1"); err != nil {
			t.Fatal(err)
		}
		var got []int
		for round := 0; round < 5; round++ {
			execs, _, _, err := tl.Poll()
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, execPIDs(execs)...)
			if err := tl.Commit(); err != nil {
				t.Fatal(err)
			}
			if len(got) >= 2 {
				break
			}
		}
		if tl.GapEvents() != 1 {
			t.Fatalf("旧文件缺失应记录 1 个缺口事件: got %d", tl.GapEvents())
		}
		// 旧文件在轮转前追加的内容 Agent 从未观察到，无法得知精确字节数，
		// 但必须记录缺口（至少 1 字节），不得当作正常完成。
		if tl.LostBytes() <= 0 {
			t.Fatalf("旧文件缺失应记录丢失字节数 > 0: got %d", tl.LostBytes())
		}
		if len(got) != 2 || got[0] != 201 || got[1] != 202 {
			t.Fatalf("旧文件缺失后新文件仍应正常采集: %v", got)
		}
	})

	t.Run("旧文件读取中途被删除", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "audit.log")
		statePath := filepath.Join(dir, "audit-cursor.json")
		block := auditExecBlock(1, 100)
		blockLen := int64(len(block))
		cfg := DefaultAuditAssemblyConfig()
		cfg.MaxBytesPerPoll = blockLen * 2

		if err := os.WriteFile(logPath, []byte(block), 0o600); err != nil {
			t.Fatal(err)
		}
		tl := NewPersistentAuditTailerWithConfig(logPath, statePath, cfg)
		if _, _, _, err := tl.Poll(); err != nil {
			t.Fatal(err)
		}
		if err := tl.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(logPath, []byte(block+auditExecBlocks(2, 101, 4)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(logPath, logPath+".1"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(logPath, []byte(auditExecBlocks(20, 201, 2)), 0o600); err != nil {
			t.Fatal(err)
		}
		// 第一轮读取旧文件前 2 个事件并提交。
		execs, _, _, err := tl.Poll()
		if err != nil {
			t.Fatal(err)
		}
		if pids := execPIDs(execs); len(pids) != 2 || pids[0] != 101 || pids[1] != 102 {
			t.Fatalf("第一轮应读取旧文件前 2 个事件: %v", pids)
		}
		if err := tl.Commit(); err != nil {
			t.Fatal(err)
		}
		// 旧文件剩余未读时被删除。
		if err := os.Remove(logPath + ".1"); err != nil {
			t.Fatal(err)
		}
		// 下一轮发现旧文件缺失：记录缺口，不输出旧文件剩余事件。
		execs, _, _, err = tl.Poll()
		if err != nil {
			t.Fatal(err)
		}
		if len(execs) != 0 {
			t.Fatalf("旧文件缺失不应输出伪造事件: %v", execPIDs(execs))
		}
		if err := tl.Commit(); err != nil {
			t.Fatal(err)
		}
		if tl.GapEvents() != 1 {
			t.Fatalf("旧文件中途删除应记录 1 个缺口: got %d", tl.GapEvents())
		}
		if tl.LostBytes() < 2*blockLen {
			t.Fatalf("应记录剩余未读字节丢失 >= %d: got %d", 2*blockLen, tl.LostBytes())
		}
		// 再下一轮应继续读取新文件。
		var got []int
		for round := 0; round < 5; round++ {
			execs, _, _, err = tl.Poll()
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, execPIDs(execs)...)
			if err := tl.Commit(); err != nil {
				t.Fatal(err)
			}
			if len(got) >= 2 {
				break
			}
		}
		if len(got) != 2 || got[0] != 201 || got[1] != 202 {
			t.Fatalf("旧文件缺失后应继续读取新文件: %v", got)
		}
	})

	t.Run("停机期间旧文件被删除", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "audit.log")
		statePath := filepath.Join(dir, "audit-cursor.json")
		cfg := DefaultAuditAssemblyConfig()
		block := auditExecBlock(1, 100)
		if err := os.WriteFile(logPath, []byte(block), 0o600); err != nil {
			t.Fatal(err)
		}
		tl1 := NewPersistentAuditTailerWithConfig(logPath, statePath, cfg)
		if _, _, _, err := tl1.Poll(); err != nil {
			t.Fatal(err)
		}
		if err := tl1.Commit(); err != nil {
			t.Fatal(err)
		}
		// 停机期间旧文件有新增内容，随后轮转且旧文件被删除。
		if err := os.WriteFile(logPath, []byte(block+auditExecBlocks(2, 101, 3)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(logPath, logPath+".1"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(logPath, []byte(auditExecBlocks(20, 201, 2)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(logPath + ".1"); err != nil {
			t.Fatal(err)
		}
		tl2 := NewPersistentAuditTailerWithConfig(logPath, statePath, cfg)
		var got []int
		for round := 0; round < 5; round++ {
			execs, _, _, err := tl2.Poll()
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, execPIDs(execs)...)
			if err := tl2.Commit(); err != nil {
				t.Fatal(err)
			}
			if len(got) >= 2 {
				break
			}
		}
		if tl2.GapEvents() < 1 {
			t.Fatalf("停机期间旧文件被删除应记录缺口: got %d", tl2.GapEvents())
		}
		if tl2.LostBytes() < 1 {
			t.Fatalf("停机期间旧文件被删除应记录丢失字节: got %d", tl2.LostBytes())
		}
		if len(got) != 2 || got[0] != 201 || got[1] != 202 {
			t.Fatalf("停机轮转旧文件缺失后新文件仍应采集: %v", got)
		}
	})
}

// TestAuditRotationRestartMidwayResumesRotations 验证旧文件未读完时持久化 rotations 游标，
// Agent 重启后继续补读旧文件剩余部分且不丢不重。
func TestAuditRotationRestartMidwayResumesRotations(t *testing.T) {
	requireRotationSupport(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	statePath := filepath.Join(dir, "audit-cursor.json")
	block := auditExecBlock(1, 100)
	blockLen := int64(len(block))
	cfg := DefaultAuditAssemblyConfig()
	cfg.MaxBytesPerPoll = blockLen * 2

	if err := os.WriteFile(logPath, []byte(block), 0o600); err != nil {
		t.Fatal(err)
	}
	tl1 := NewPersistentAuditTailerWithConfig(logPath, statePath, cfg)
	if _, _, _, err := tl1.Poll(); err != nil {
		t.Fatal(err)
	}
	if err := tl1.Commit(); err != nil {
		t.Fatal(err)
	}
	oldSize := blockLen + int64(len(auditExecBlocks(2, 101, 6)))
	if err := os.WriteFile(logPath, []byte(block+auditExecBlocks(2, 101, 6)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte(auditExecBlocks(20, 201, 2)), 0o600); err != nil {
		t.Fatal(err)
	}

	// 第一轮只读旧文件前 2 个事件并提交，此时游标应持久化 rotations。
	execs, _, _, err := tl1.Poll()
	if err != nil {
		t.Fatal(err)
	}
	if pids := execPIDs(execs); len(pids) != 2 || pids[0] != 101 || pids[1] != 102 {
		t.Fatalf("第一轮应读取旧文件前 2 个事件: %v", pids)
	}
	if err := tl1.Commit(); err != nil {
		t.Fatal(err)
	}
	cur := readAuditCursorFile(t, statePath)
	if len(cur.Rotations) != 1 || cur.Rotations[0].Offset != blockLen+2*blockLen || cur.Rotations[0].Size != oldSize {
		t.Fatalf("重启前游标应包含未读完旧文件的进度: %+v", cur)
	}

	// 模拟 Agent 重启：新 tailer 从持久化游标恢复，继续读取旧文件剩余 4 个事件，再读新文件。
	tl2 := NewPersistentAuditTailerWithConfig(logPath, statePath, cfg)
	var got []int
	for round := 0; round < 10; round++ {
		execs, _, _, err := tl2.Poll()
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, execPIDs(execs)...)
		if err := tl2.Commit(); err != nil {
			t.Fatal(err)
		}
		if len(got) >= 6 {
			break
		}
	}
	if len(got) != 6 {
		t.Fatalf("重启后应补完旧文件剩余 4 个事件 + 新文件 2 个事件: got=%v", got)
	}
	want := []int{103, 104, 105, 106, 201, 202}
	for i, p := range want {
		if got[i] != p {
			t.Fatalf("重启续读事件错误: want=%v got=%v", want, got)
		}
	}
	if tl2.GapEvents() != 0 || tl2.LostBytes() != 0 {
		t.Fatalf("重启续读不应产生缺口: gap=%d lost=%d", tl2.GapEvents(), tl2.LostBytes())
	}
	// 全部读完后不应重复。
	if execs, _, _, err := tl2.Poll(); err != nil || len(execs) != 0 {
		t.Fatalf("重启续读完成后不应重复输出: %v err=%v", execPIDs(execs), err)
	}
}
