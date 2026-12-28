// Package fsutil 提供以“逻辑根目录”为基准的文件访问封装。
//
// 工具默认扫描真实根目录 "/"；通过 --root 可指向一个离线采集包（tar 解包目录），
// 便于在分析机 / Windows 开发机上对样本数据做只读巡检。
package fsutil

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// MaxReadSize 单文件读取上限（默认 8MB），防止被大文件拖垮。
const MaxReadSize = 8 << 20

// Root 逻辑根目录。
type Root struct {
	dir string
	abs string
}

// NewRoot 创建根目录封装。dir 为空或 "/" 表示真实根。
func NewRoot(dir string) *Root {
	dir = strings.TrimSpace(dir)
	if dir == "" || dir == "/" {
		return &Root{dir: ""}
	}
	dir = filepath.ToSlash(filepath.Clean(dir))
	dir = strings.TrimRight(dir, "/")
	r := &Root{dir: dir}
	if abs, err := filepath.Abs(filepath.FromSlash(dir)); err == nil {
		r.abs = strings.TrimRight(filepath.ToSlash(abs), "/")
	}
	return r
}

// Dir 返回根目录字符串（真实根为空串）。
func (r *Root) Dir() string { return r.dir }

// IsLive 是否扫描真实系统根。
func (r *Root) IsLive() bool { return r.dir == "" }

// Path 把逻辑路径（如 /etc/passwd）映射为实际路径。
func (r *Root) Path(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if p == "" || p == "/" {
		if r.dir == "" {
			return "/"
		}
		return r.dir
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if r.dir == "" {
		return p
	}
	return r.dir + p
}

// Logical 把实际路径还原为逻辑路径（用于输出）。
func (r *Root) Logical(actual string) string {
	a := filepath.ToSlash(filepath.Clean(actual))
	if r.dir == "" {
		return a
	}
	// 优先用绝对路径比较，避免 filepath.Glob 清理 "./" 后前缀不一致。
	if r.abs != "" {
		if absA, err := filepath.Abs(filepath.FromSlash(a)); err == nil {
			absA = strings.TrimRight(filepath.ToSlash(absA), "/")
			if absA == r.abs {
				return "/"
			}
			if strings.HasPrefix(absA, r.abs+"/") {
				return absA[len(r.abs):]
			}
		}
	}
	if strings.HasPrefix(a, r.dir) {
		rest := strings.TrimPrefix(a, r.dir)
		if rest == "" {
			return "/"
		}
		if !strings.HasPrefix(rest, "/") {
			rest = "/" + rest
		}
		return rest
	}
	return a
}

// Exists 判断逻辑路径是否存在。
func (r *Root) Exists(p string) bool {
	_, err := os.Lstat(r.Path(p))
	return err == nil
}

// Stat 返回文件信息。
func (r *Root) Stat(p string) (os.FileInfo, error) {
	return os.Stat(r.Path(p))
}

// Lstat 不跟随符号链接。
func (r *Root) Lstat(p string) (os.FileInfo, error) {
	return os.Lstat(r.Path(p))
}

// ReadFile 读取逻辑文件，超过上限截断。
func (r *Root) ReadFile(p string) ([]byte, error) {
	data, _, err := r.ReadBytesLimit(p, MaxReadSize)
	return data, err
}

// ReadBytesLimit 实施真正的限量读取：最多从 fd 读取 limit+1 字节用于判断是否超限，
// 而不是先完整读取再截断。返回内容、是否超限与错误。
func (r *Root) ReadBytesLimit(p string, limit int64) ([]byte, bool, error) {
	if limit <= 0 {
		limit = MaxReadSize
	}
	f, err := os.Open(r.Path(p))
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, err
	}
	RecordRead(len(data))
	if int64(len(data)) > limit {
		return data[:limit], true, nil
	}
	return data, false, nil
}

// Readlink 对逻辑路径执行 readlink 并统计调用次数。
func (r *Root) Readlink(p string) (string, error) {
	RecordReadlink()
	return os.Readlink(r.Path(p))
}

// ReadDirNamesLimit 实施真正的限量目录遍历：最多从目录读取 limit+1 个条目，
// 超限立即停止，返回按名称排序的前 limit 个条目与是否超限。
func (r *Root) ReadDirNamesLimit(p string, limit int) ([]string, bool, error) {
	if limit <= 0 {
		limit = DefaultWalkMaxEntries
	}
	f, err := os.Open(r.Path(p))
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	names, err := f.Readdirnames(limit + 1)
	if err != nil && err != io.EOF {
		return nil, false, err
	}
	RecordFDRead(len(names))
	truncated := len(names) > limit
	if truncated {
		names = names[:limit]
	}
	sort.Strings(names)
	return names, truncated, nil
}

// ReadString 读取文本文件。
func (r *Root) ReadString(p string) (string, error) {
	b, err := r.ReadFile(p)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ReadLines 读取文本文件并按行切分（去掉行尾 \r）。
func (r *Root) ReadLines(p string) ([]string, error) {
	data, err := r.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return SplitLines(data), nil
}

// SplitLines 把字节切片切分为行。
func SplitLines(data []byte) []string {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var out []string
	for sc.Scan() {
		out = append(out, strings.TrimRight(sc.Text(), "\r"))
	}
	return out
}

// ReadDir 读取目录项，返回按名称排序的 os.DirEntry 列表。
func (r *Root) ReadDir(p string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(r.Path(p))
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, nil
}

// Glob 支持逻辑路径的通配，例如 /etc/cron.d/*。
func (r *Root) Glob(pattern string) []string {
	actual := r.Path(pattern)
	matches, err := filepath.Glob(actual)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, r.Logical(m))
	}
	sort.Strings(out)
	return out
}

// WalkOptions 目录遍历选项。
type WalkOptions struct {
	MaxDepth   int      // 最大深度，0 表示不限
	MaxEntries int      // 单次遍历最多访问条目数，<=0 时使用 DefaultWalkMaxEntries
	SkipDirs   []string // 逻辑路径前缀，命中则跳过
	SkipHidden bool
	FollowLink bool
}

// DefaultWalkMaxEntries 单次目录遍历的默认条目上限，防止巡检在超大目录上无界展开。
const DefaultWalkMaxEntries = 20000

// Walk 遍历逻辑目录，回调参数为逻辑路径与 DirEntry。
func (r *Root) Walk(dir string, opt WalkOptions, fn func(logical string, entry os.DirEntry) error) error {
	base := strings.TrimRight(dir, "/")
	if base == "" {
		base = "/"
	}
	maxEntries := opt.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultWalkMaxEntries
	}
	entriesSeen := 0
	var walk func(logical string, depth int) error
	walk = func(logical string, depth int) error {
		entries, err := os.ReadDir(r.Path(logical))
		if err != nil {
			if depth == 0 {
				return err
			}
			return nil
		}
		for _, e := range entries {
			if entriesSeen >= maxEntries {
				return nil
			}
			entriesSeen++
			child := strings.TrimRight(logical, "/") + "/" + e.Name()
			if e.IsDir() {
				skip := false
				for _, s := range opt.SkipDirs {
					s = strings.TrimRight(s, "/")
					if child == s || strings.HasPrefix(child, s+"/") {
						skip = true
						break
					}
				}
				if skip {
					continue
				}
				if opt.SkipHidden && strings.HasPrefix(e.Name(), ".") {
					continue
				}
				// 目录本身也回调一次（便于发现隐藏目录等），再决定是否递归。
				if err := fn(child, e); err != nil {
					return err
				}
				if opt.MaxDepth > 0 && depth+1 > opt.MaxDepth {
					continue
				}
				if err := walk(child, depth+1); err != nil {
					return err
				}
				continue
			}
			if err := fn(child, e); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(base, 0)
}

// IsNotExist 判断错误是否为不存在。
func IsNotExist(err error) bool {
	return errors.Is(err, os.ErrNotExist)
}

// FileModeString 返回 unix 风格权限串，例如 -rwxr-xr-x。
func FileModeString(m os.FileMode) string {
	return m.String()
}

// IsWorldWritable 判断权限是否对任意用户可写。
func IsWorldWritable(m os.FileMode) bool {
	return m.Perm()&0o002 != 0
}

// IsGroupWritable 判断是否组可写。
func IsGroupWritable(m os.FileMode) bool {
	return m.Perm()&0o020 != 0
}

// IsExecutable 判断是否带执行位。
func IsExecutable(m os.FileMode) bool {
	return m.Perm()&0o111 != 0
}
