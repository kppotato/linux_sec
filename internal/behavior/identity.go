package behavior

import (
	"strconv"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// EnrichProcessKeys 为 audit 事件补齐 HostID 与 StartTime，形成与 /proc 快照一致的
// ProcessKey = HostID + PID + StartTime。按 PID 在单轮内缓存 stat 读取，避免每条事件重复读。
// 进程已退出或 stat 不可读时保留 Incomplete=true，绝不把不完整身份当作已确认的同一进程。
func EnrichProcessKeys(root *fsutil.Root, hostID string, execs []model.ExecEvent, files []model.FileEvent, nets []model.NetEvent) {
	cache := map[int]model.ProcessKey{}
	enrich := func(k *model.ProcessKey) {
		if k == nil || k.PID <= 0 {
			return
		}
		if full, ok := cache[k.PID]; ok {
			full.PID = k.PID
			*k = full
			return
		}
		full := model.ProcessKey{HostID: hostID, PID: k.PID, Incomplete: true}
		if root != nil {
			if st, err := root.ReadString("/proc/" + strconv.Itoa(k.PID) + "/stat"); err == nil {
				if _, _, _, _, start, ok := parseStatFields(st); ok && start > 0 {
					full.StartTime = start
					full.Incomplete = false
				}
			}
		}
		cache[k.PID] = full
		*k = full
	}
	for i := range execs {
		enrich(&execs[i].Proc)
	}
	for i := range files {
		enrich(&files[i].Proc)
	}
	for i := range nets {
		enrich(&nets[i].Proc)
	}
}
