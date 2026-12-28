package sysinfo

import (
	"os"
	"sort"
	"strconv"
	"strings"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
)

// ProcSummary 进程最小画像（角色识别用）。
type ProcSummary struct {
	PID     int
	Name    string
	Cmdline string
	UID     int
}

// ListProcs 读取 /proc 下的进程概要（失败返回 nil）。
func ListProcs(root *fsutil.Root) []ProcSummary {
	entries, err := root.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []ProcSummary
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		base := "/proc/" + e.Name()
		p := ProcSummary{PID: pid}
		if b, err := root.ReadFile(base + "/comm"); err == nil {
			p.Name = strings.TrimSpace(string(b))
		}
		if b, err := root.ReadFile(base + "/cmdline"); err == nil {
			p.Cmdline = strings.TrimSpace(strings.ReplaceAll(strings.TrimRight(string(b), "\x00"), "\x00", " "))
		}
		if lines, err := root.ReadLines(base + "/status"); err == nil {
			for _, l := range lines {
				if strings.HasPrefix(l, "Name:") && p.Name == "" {
					p.Name = strings.TrimSpace(strings.TrimPrefix(l, "Name:"))
				}
				if strings.HasPrefix(l, "Uid:") {
					fs := strings.Fields(strings.TrimPrefix(l, "Uid:"))
					if len(fs) > 0 {
						p.UID, _ = strconv.Atoi(fs[0])
					}
				}
			}
		}
		out = append(out, p)
	}
	return out
}

// 进程名 -> 服务角色（精确匹配，避免误伤）。
var roleByProcName = map[string]string{
	// 数据库 / 分布式数据库
	"mysqld": "database:mysql", "mariadbd": "database:mariadb",
	"tidb-server": "database:tidb", "tikv-server": "database:tikv", "pd-server": "database:pd",
	"tiflash": "database:tiflash", "tiflash-server": "database:tiflash",
	"drainer": "database:tidb-binlog", "pump": "database:tidb-binlog", "cdc": "database:tidb-cdc",
	"postgres": "database:postgresql", "mongod": "database:mongodb", "redis-server": "database:redis",
	"memcached": "database:memcached", "clickhouse-server": "database:clickhouse",
	"elasticsearch": "database:elasticsearch", "mongos": "database:mongodb",
	// 中间件 / 消息
	"kafka": "message:kafka", "rabbitmq-server": "message:rabbitmq", "beam.smp": "message:erlang",
	// Web
	"nginx": "web:nginx", "httpd": "web:apache", "php-fpm": "web:php-fpm", "node": "web:node",
	// 容器运行时
	"dockerd": "container:docker", "containerd": "container:containerd", "kubelet": "container:kubelet",
}

// 进程名 -> 数据库类服务端口（暴露面提示用）。
var dbPortsByRole = map[string]int{
	"database:mysql": 3306, "database:mariadb": 3306, "database:tidb": 4000,
	"database:tikv": 20160, "database:pd": 2379, "database:tiflash": 3930,
	"database:postgresql": 5432, "database:mongodb": 27017, "database:redis": 6379,
	"database:memcached": 11211, "database:clickhouse": 8123, "database:elasticsearch": 9200,
}

// KnownDBPorts 常见数据库服务端口集合。
var KnownDBPorts = map[int]bool{
	3306: true, 4000: true, 2379: true, 2380: true, 20160: true, 20180: true, 3930: true, 5432: true,
	6379: true, 27017: true, 11211: true, 8123: true, 9000: true, 9200: true, 9300: true,
}

// DetectRoles 根据进程画像识别主机角色（如 database:tidb、database:mysql）。
func DetectRoles(root *fsutil.Root) []string {
	procs := ListProcs(root)
	if len(procs) == 0 {
		return nil
	}
	set := map[string]bool{}
	for _, p := range procs {
		name := strings.ToLower(strings.TrimSpace(p.Name))
		if name == "" {
			continue
		}
		if role, ok := roleByProcName[name]; ok {
			set[role] = true
			continue
		}
		// 部分环境进程名被截断或带后缀，用 cmdline 兜底精确判断。
		fields := strings.Fields(p.Cmdline)
		if len(fields) == 0 {
			continue
		}
		base := fields[0]
		if idx := strings.LastIndex(base, "/"); idx >= 0 {
			base = base[idx+1:]
		}
		base = strings.ToLower(base)
		if role, ok := roleByProcName[base]; ok {
			set[role] = true
			continue
		}
		if strings.Contains(base, "java") && strings.Contains(strings.ToLower(p.Cmdline), "tomcat") {
			set["web:tomcat"] = true
		}
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// IsDBRole 判断角色是否为数据库类。
func IsDBRole(role string) bool { return strings.HasPrefix(role, "database:") }

// RoleOfProc 按进程名返回角色。
func RoleOfProc(name string) (string, bool) {
	r, ok := roleByProcName[strings.ToLower(strings.TrimSpace(name))]
	return r, ok
}

// IsDBProcName 判断进程名是否属于数据库/缓存类服务。
func IsDBProcName(name string) bool {
	r, ok := RoleOfProc(name)
	return ok && IsDBRole(r)
}

// DBPortForRole 返回角色对应端口（无则 0）。
func DBPortForRole(role string) int { return dbPortsByRole[role] }

// RoleLabel 返回角色中文展示名。
func RoleLabel(role string) string {
	parts := strings.SplitN(role, ":", 2)
	if len(parts) != 2 {
		return role
	}
	cat := map[string]string{
		"database": "数据库", "web": "Web", "message": "消息队列", "container": "容器运行时",
	}[parts[0]]
	name := parts[1]
	switch parts[1] {
	case "mysql":
		name = "MySQL"
	case "mariadb":
		name = "MariaDB"
	case "tidb":
		name = "TiDB"
	case "tikv":
		name = "TiKV"
	case "pd":
		name = "PD"
	case "tiflash":
		name = "TiFlash"
	case "tidb-binlog":
		name = "TiDB Binlog"
	case "tidb-cdc":
		name = "TiCDC"
	case "postgresql":
		name = "PostgreSQL"
	case "mongodb":
		name = "MongoDB"
	case "redis":
		name = "Redis"
	case "memcached":
		name = "Memcached"
	case "clickhouse":
		name = "ClickHouse"
	case "elasticsearch":
		name = "Elasticsearch"
	case "nginx":
		name = "Nginx"
	case "apache":
		name = "Apache"
	case "tomcat":
		name = "Tomcat"
	case "java":
		name = "Java"
	case "node":
		name = "Node.js"
	case "php-fpm":
		name = "PHP-FPM"
	case "kafka":
		name = "Kafka"
	case "rabbitmq":
		name = "RabbitMQ"
	}
	if cat == "" {
		return name
	}
	return cat + " · " + name
}

// RoleCategory 返回角色分类（database/web/message/container/...）。
func RoleCategory(role string) string {
	if idx := strings.Index(role, ":"); idx > 0 {
		return role[:idx]
	}
	return role
}

var _ = os.Hostname
