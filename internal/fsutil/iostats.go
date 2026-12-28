package fsutil

import "sync/atomic"

// IOStats 累计 procfs/文件读取工作量，供 ResourceManager 计算业务影响指标。
type IOStats struct {
	BytesRead     int64
	ReadCalls     int64
	ReadlinkCalls int64
	MapsReads     int64
	FDReads       int64
}

var (
	ioBytesRead     int64
	ioReadCalls     int64
	ioReadlinkCalls int64
	ioMapsReads     int64
	ioFDReads       int64
)

// RecordRead 记录一次有限量读取的字节数。
func RecordRead(n int) {
	if n > 0 {
		atomic.AddInt64(&ioBytesRead, int64(n))
	}
	atomic.AddInt64(&ioReadCalls, 1)
}

// RecordReadlink 记录一次 readlink 调用。
func RecordReadlink() { atomic.AddInt64(&ioReadlinkCalls, 1) }

// RecordMapsRead 记录一次 /proc/<pid>/maps 读取及其字节数。
func RecordMapsRead(n int) {
	atomic.AddInt64(&ioMapsReads, 1)
	RecordRead(n)
}

// RecordFDRead 记录一次 FD 目录遍历及实际读取的条目数。
func RecordFDRead(n int) { atomic.AddInt64(&ioFDReads, int64(n)) }

// SnapshotIO 返回进程启动以来的累计读取工作量。
func SnapshotIO() IOStats {
	return IOStats{
		BytesRead:     atomic.LoadInt64(&ioBytesRead),
		ReadCalls:     atomic.LoadInt64(&ioReadCalls),
		ReadlinkCalls: atomic.LoadInt64(&ioReadlinkCalls),
		MapsReads:     atomic.LoadInt64(&ioMapsReads),
		FDReads:       atomic.LoadInt64(&ioFDReads),
	}
}
