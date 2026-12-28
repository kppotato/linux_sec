package checks

import (
	"testing"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestContainerCheck(t *testing.T) {
	root := buildFixture(t)
	// 在既有 fixture 上补充容器特征。
	writeTo(t, root, "/.dockerenv", "")
	writeTo(t, root, "/proc/1/cgroup", "0::/kubepods.slice/kubepods-burstable-pod1234.slice/cri-containerd-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n")
	writeTo(t, root, "/proc/self/status", "Name:\tapp\nCapEff:\t0000003fffffffff\nUid:\t0\t0\t0\t0\n")
	writeTo(t, root, "/proc/self/mountinfo", "100 50 8:1 / /host rw,relatime - ext4 /dev/sda1 rw\n101 50 8:1 /var/lib/docker /data rw,relatime - none /dev/sda1 rw\n")
	writeTo(t, root, "/proc/1/environ", "PATH=/usr/bin\x00MYSQL_ROOT_PASSWORD=supersecret\x00")
	writeTo(t, root, "/var/run/docker.sock", "")

	ctx := newTestContext(root)
	runContainerCheck(ctx)
	fs := ctx.Findings()
	for _, name := range []string{"特权模式", "运行时 socket", "宿主机文件系统", "敏感宿主机路径", "敏感凭据", "root 用户运行"} {
		if len(findByTitle(fs, name)) == 0 {
			t.Errorf("容器检查未检出 [%s]，现有: %v", name, titles(fs))
		}
	}
	// 环境变量值必须脱敏。
	for _, f := range fs {
		if containsStr(f.Evidence, "supersecret") {
			t.Errorf("环境变量值未脱敏: %s", f.Evidence)
		}
	}
}

func TestContainerCheckNonContainer(t *testing.T) {
	root := buildFixture(t)
	writeTo(t, root, "/proc/1/cgroup", "0::/init.scope\n")
	ctx := newTestContext(root)
	runContainerCheck(ctx)
	if len(ctx.Findings()) != 0 {
		t.Errorf("非容器环境不应产生容器告警: %v", titles(ctx.Findings()))
	}
}

func TestServiceCheckTiDB(t *testing.T) {
	root := buildFixture(t)
	writeTo(t, root, "/proc/100/comm", "tidb-server\n")
	writeTo(t, root, "/proc/100/cmdline", "/usr/local/bin/tidb-server\x00-P\x004000\x00")
	writeTo(t, root, "/proc/100/status", "Name:\ttidb-server\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\n")
	writeTo(t, root, "/proc/200/comm", "mysqld\n")
	writeTo(t, root, "/proc/200/cmdline", "/usr/sbin/mysqld\x00--user=root\x00")
	writeTo(t, root, "/proc/200/status", "Name:\tmysqld\nPPid:\t1\nUid:\t0\t0\t0\t0\n")
	// 4000(tidb) 监听 0.0.0.0；3306(mysql) 监听 127.0.0.1
	writeTo(t, root, "/proc/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
		"   0: 00000000:0FA0 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 20001 1 0 100 0 0 10 0\n"+
		"   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0 0 20002 1 0 100 0 0 10 0\n")

	ctx := newTestContext(root)
	runServiceCheck(ctx)
	fs := ctx.Findings()

	// 1) 角色识别（含 TiDB、MySQL）。
	if len(findByTitle(fs, "识别到主机服务角色")) == 0 {
		t.Fatalf("未识别服务角色: %v", titles(fs))
	}
	roleFinding := findByTitle(fs, "识别到主机服务角色")[0]
	if !containsStr(roleFinding.Evidence, "database:tidb") || !containsStr(roleFinding.Evidence, "database:mysql") {
		t.Errorf("角色证据缺少 tidb/mysql: %s", roleFinding.Evidence)
	}
	// 2) mysqld 以 root 运行 -> High；tidb 以普通用户运行 -> 无告警。
	rootProcs := findByTitle(fs, "以 root 身份运行")
	if len(rootProcs) != 1 || !containsStr(rootProcs[0].Target, "mysqld") || rootProcs[0].Severity != model.High {
		t.Errorf("root 运行数据库进程判定错误: %v", titles(fs))
	}
	// 3) 4000 对外监听 -> Medium；3306 仅本机 -> 不告警。
	exposed := findByTitle(fs, "监听所有地址")
	if len(exposed) != 1 || !containsStr(exposed[0].Title, "4000") {
		t.Errorf("数据库端口暴露判定错误: %v", titles(fs))
	}
	// 4) 数据库进程本身不应被当成恶意进程。
	if len(findByTitle(fs, "挖矿")) != 0 {
		t.Errorf("数据库进程被误报为恶意进程: %v", titles(fs))
	}
}

func TestHostContainerAudit(t *testing.T) {
	root := buildFixture(t)
	const k8sID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cg := "0::/kubepods.slice/kubepods-burstable-pod8f3c2a11.slice/cri-containerd-" + k8sID + ".scope\n"
	writeTo(t, root, "/proc/2001/cgroup", cg)
	writeTo(t, root, "/proc/2001/comm", "checkout-api\n")
	writeTo(t, root, "/proc/2001/status", "Name:\tcheckout-api\nUid:\t0\t0\t0\t0\nCapEff:\t0000003fffffffff\n")
	writeTo(t, root, "/proc/2001/environ", "PATH=/usr/bin\x00DB_PASSWORD=supersecret\x00")
	writeTo(t, root, "/proc/2001/mountinfo", "100 50 0:30 / / rw,relatime - overlay overlay rw\n"+
		"101 100 8:1 /var/lib/docker /host/docker rw,relatime - ext4 /dev/sda1 rw\n"+
		"102 100 0:32 / /var/run/docker.sock rw,relatime - tmpfs none rw\n")
	writeTo(t, root, "/proc/2001/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
		"   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0 0 20001 1 0 100 0 0 10 0\n"+
		"   1: 0A00000A:9C40 097100CB:115C 01 00000000:00000000 00:00000000 00000000     0 0 20003 1 0 100 0 0 10 0\n")

	ctx := newTestContext(root)
	runContainerCheck(ctx)
	fs := ctx.Findings()
	for _, name := range []string{"宿主机发现", "特权模式", "运行时 socket", "宿主机文件系统", "敏感凭据", "可疑外联", "网络连接概览", "root 用户运行"} {
		if len(findByTitle(fs, name)) == 0 {
			t.Errorf("宿主机侧容器巡检未检出 [%s]，现有: %v", name, titles(fs))
		}
	}
	// 明文口令值不应出现在任何证据里。
	for _, f := range fs {
		if containsStr(f.Evidence, "supersecret") {
			t.Errorf("敏感值泄露到证据: %s", f.Evidence)
		}
	}
	// 容器名应被识别。
	if len(findByTitle(fs, "checkout-api")) == 0 {
		t.Errorf("未识别容器名 checkout-api: %v", titles(fs))
	}
}

func TestContainerReverseShellConnection(t *testing.T) {
	ctx := newTestContext(buildFixture(t))
	c := model.ContainerInfo{
		Name: "victim", ShortID: "abcdef012345", InitPID: 1234, Running: true,
		Connections: []model.ConnInfo{
			{Proto: "tcp", LocalIP: "10.0.0.10", LocalPort: 40000, RemoteIP: "203.0.113.9", RemotePort: 4444, State: "ESTABLISHED", PID: 55, Process: "bash"},
			{Proto: "tcp", LocalIP: "10.0.0.10", LocalPort: 80, State: "LISTEN"},
		},
	}
	auditContainerNetwork(ctx, c, "container victim (abcdef012345)")
	fs := ctx.Findings()
	if len(findByTitle(fs, "反弹 Shell")) == 0 {
		t.Fatalf("未检出反弹 Shell 外联: %v", titles(fs))
	}
	if len(findByTitle(fs, "网络连接概览")) == 0 {
		t.Errorf("缺少连接概览: %v", titles(fs))
	}
}
