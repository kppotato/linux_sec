//go:build !windows

package server

import "os"

// dirSyncDefault 在 Unix 上同步父目录，确保原子 rename 持久化。
func dirSyncDefault(d *os.File) error { return d.Sync() }
