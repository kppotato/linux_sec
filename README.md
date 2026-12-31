# linux_Sentinel_Sec

Linux 主机安全巡检与入侵定位平台：**Agent（装在物理机 / 虚拟机 / 数据库服务器宿主机上，容器内不装）→ 服务端存储 → Web 展示**，同时保留单机 CLI 巡检模式。

- 单二进制，仅依赖 Go 标准库，可离线编译；展示页面内嵌，无外网资源。
- 只读采集、非侵入：不 ptrace、不 exec 进容器、不发信号、不写容器文件系统；对宿主机负载有界并自适应降级。
- 原则：**监控不能影响业务；采集不完整不能产生错误判断；高危事件不能静默丢失**。

![dashboard](testdata/screenshots/dashboard.png)

## 目录

- [架构与数据流](#架构与数据流)
- [快速开始](#快速开始)
- [采集与检测能力](#采集与检测能力)
- [高危事件可靠性链路](#高危事件可靠性链路)
- [性能保护与业务影响控制](#性能保护与业务影响控制)
- [上报与存储模型](#上报与存储模型)
- [服务端 API](#服务端-api)
- [配置与参数](#配置与参数)
- [部署与单机 CLI](#部署与单机-cli)
- [测试与验证](#测试与验证)
- [目录结构](#目录结构)
- [边界与未完成项](#边界与未完成项)

## 架构与数据流

```
┌──────────── Linux 物理机 / 虚拟机 / 数据库服务器（容器内部不安装任何 Agent） ────────────┐
│  sentinel agent（只读、非侵入、低开销）                                                 │
│   ├─ 主机巡检       系统画像 / 运行时判定 / 10 类检查项（账号、SSH、持久化、进程、行为、     │
│   │                 文件、日志、内核、容器、服务角色）                                   │
│   ├─ 容器外部发现   读 /proc/<pid>/cgroup 归组容器进程（docker/containerd/cri-o/podman/K8s）│
│   │                 + 可选只读 Docker Engine API（GET，仅补齐镜像/名称/特权/端口映射）      │
│   ├─ 容器内连接     读 /proc/<pid>/net/{tcp,tcp6,udp,udp6}：监听端口、外联、远端 IP:端口  │
│   ├─ 容器安全面     特权 CapEff、docker.sock、宿主机块设备/敏感目录挂载、host 网络/PID/IPC │
│   ├─ 容器资源       cgroup v2 memory.current/memory.max/cpu.stat                       │
│   ├─ 入侵行为采集   /proc 快照差分 + auditd 日志 + 服务进程 maps/fd/fdinfo/status 深检    │
│   └─ 本地留存       baseline/YYYY-MM-DD.json（7 天）、anomalies.json、spool/、wal/       │
└──────────────────────────────────────┬─────────────────────────────────────────────────┘
                                       │ ① POST /api/v1/agent/heartbeat  ~100B 周期心跳
                                       │ ② POST /api/v1/agent/anomaly    仅 critical/high 发现与事件
                                       │ ③ POST /api/v1/agent/incident   入侵节点增量（幂等）
                                       │ ④ POST /api/v1/agent/report     （可选 --full-report 调试）
                                       ▼
┌────────────────────────── sentinel server ───────────────────────────┐
│  REST API  /overview · /anomalies · /agents · /incidents · /healthz   │
│  文件存储  data/hosts/<agent>.json · data/anomalies/<agent>.json      │
│            data/incidents/<agent>.json（每台异常 ≤200 条、节点证据裁剪）│
│  Web 展示  KPI（纳管/活动异常/疑似被控制/已恢复）· 活动异常与入侵节点面板 │
│            主机详情抽屉：画像、进程链/证据/建议/ATT&CK、15s 自动刷新     │
└───────────────────────────────────────────────────────────────────────┘
```

## 快速开始

### 构建

```bash
go build -o bin/linux_Sentinel_Sec .     # 当前平台
make build-linux                          # 交叉编译 linux amd64 / arm64
# 或 Windows 下运行 build.bat
install -m 755 bin/linux_Sentinel_Sec_linux_amd64 /usr/local/bin/sentinel
```

### 启动服务端（production 模式默认强制 HTTPS + mTLS + 全量鉴权）

```bash
# 1) 准备 0600 凭据文件（普通文件、非符号链接、所有者为运行用户、父目录不可被组/其他用户写）
printf 'web-01:web-secret-token-0123456789\ndb-01:db-secret-token-0123456789\n' > /etc/sentinel/agents.txt
printf 'analyst:admin:admin-secret-token-0123456789\n' > /etc/sentinel/admins.txt
printf 'root:superadmin:super-secret-token-0123456789\n' > /etc/sentinel/superadmins.txt
chmod 600 /etc/sentinel/agents.txt /etc/sentinel/admins.txt /etc/sentinel/superadmins.txt

# 2) 证书要求：客户端证书 CN 必须等于 AgentID（Agent）或管理员用户名（管理端）
#    生产必须配置由客户端证书签发 CA 签名、未过期的 client.crl

# 3) 启动（production 缺凭据、TLS、--client-ca 或 --client-crl 均拒绝启动）
sentinel server --mode production --listen :8443 --data /var/lib/sentinel \
  --agent-credentials /etc/sentinel/agents.txt \
  --admin-token-file /etc/sentinel/admins.txt \
  --superadmin-token-file /etc/sentinel/superadmins.txt \
  --tls-cert /etc/sentinel/server.pem --tls-key /etc/sentinel/server-key.pem \
  --client-ca /etc/sentinel/agent-ca.pem --client-crl /etc/sentinel/client.crl

# 浏览器打开 https://<服务端IP>:8443/，导入 CN=管理员用户名 的客户端证书，
# 再用 Basic Auth 输入 用户名:管理员Token 登录
```

### 启动 Agent（装在宿主机，容器内不装）

```bash
# 物理机 / 虚机 / MySQL / TiDB 节点统一装一个 Agent，宿主机侧发现并巡检本机容器
sentinel agent --server https://10.0.0.5:8443 --token-file /etc/sentinel/agent.token \
  --tls-ca /etc/sentinel/server-ca.pem --tls-cert /etc/sentinel/agent.pem \
  --tls-key /etc/sentinel/agent-key.pem --interval 5m

# 只巡检主机自身、不碰容器
sentinel agent --server https://10.0.0.5:8443 --token-file /etc/sentinel/agent.token --no-container-scan

# 无 Docker socket 权限：仅通过 /proc 发现容器与连接
sentinel agent --server https://10.0.0.5:8443 --token-file /etc/sentinel/agent.token --no-docker-api
```

建议以 root 运行（读取 `/etc/shadow`、`/proc/*/environ`、容器进程网络命名空间）；权限不足的检查项会自动跳过并标注。Linux 下启用 `--perf` 时 Agent 自动 `nice=10`，业务优先。

### 身份分离、传输安全与凭据轮换

- **身份严格分离**：Agent Token 只能访问 `/api/v1/agent/*`，永远无法访问管理端 API 或 Web 页面；管理端凭据（`admin` / `superadmin`）不能用于上报。服务端只保存 Token 的 SHA-256 哈希，不保存明文。production 禁止从命令行参数或对应环境变量传递服务端明文 Token；HTTPS Agent 拒绝 `--token` / `SENTINEL_TOKEN`，只从 Unix 权限受控的普通 `--token-file` 读取（权限过宽、符号链接、特殊文件、空文件、读取失败均拒绝且不回退）。
- **AgentID 绑定**：`--agent-credentials` 为每台 Agent 独立凭据并绑定 `agent_id`，修改请求体 `agent_id` 冒充其他主机直接 403。仅兼容旧部署的 `--token` / `--token-file` 模式在首次上报时自动绑定该 Token 与 `agent_id`，此后同样禁止改绑。
- **凭据生命周期与文件保护**：`GET /api/v1/admin/credentials`、`POST /api/v1/admin/credentials/{register|rotate|disable|enable|revoke}`（仅 `superadmin`）。`data/agent-credentials.json`（`0600`）是唯一权威数据源，初始 `--agent-credentials` 仅在首次初始化生效，重启绝不复活已撤销/禁用 Token；所有变更采用事务式持久化（副本写入临时文件 → `0600` → fsync → 原子 rename → 目录 fsync → 成功后才提交内存），任一失败返回明确错误且内存不提交；禁用/撤销立即生效；轮换保留旧 Token 5 分钟宽限期，保证 WAL 在途重试不丢事件；过期/撤销 Token 不允许通过 Enable 或重复 Register 恢复；新 Token 仅在响应中返回一次，绝不写入日志或审计；动态注册同样校验与管理员 Token 不冲突。若注册/轮换已提交但审计 complete 写入失败，接口返回 500 与 `op_id`（需恢复核对），仍在该响应中返回新 Token 一次，调用方需先安全保存该 Token 后再处理恢复状态。凭据文件、审计文件及锁文件均拒绝符号链接/特殊文件与不安全权限；Unix 会检查路径上全部目录组件的类型、所有者与组/其他用户写权限，凭据锁通过跨进程 `flock` 串行化初始化并拒绝硬链接锁文件。生产数据目录建议由服务运行用户或 root 所有且不可被其他用户写入。
- **独立安全审计与恢复闸门**：`data/security-audit.jsonl` + `data/security-audit.jsonl.state`（均 `0600`、append-only、逐条 fsync），包含递增序号、前序哈希与当前哈希链；事件关闭与凭据管理采用两阶段审计（先写 `intent` 且不成功即拒绝执行业务 → 执行业务 → 写 `complete`）。启动 `Reconcile` 只在持久化操作 ID 证明业务已提交，或业务状态严格等于 intent 记录的操作前状态、可证明状态未改变时，分别记录 `committed` / `not_applied` 结果；`mismatch` 与 `unknown` 保持 pending，绝不靠追加 `recovered` 清除，服务拒绝正常启动，需人工核对业务文件与审计记录后恢复。业务数据缺失/损坏、凭据库无法从权威文件加载、凭据状态与 intent 不匹配都会 fail-closed。审计链损坏、重复序号、内容变化、尾部截断或替换明确报错，绝不当成空日志；`GET /api/v1/admin/audit` 仅 `superadmin` 可读。哈希链可检测未同步篡改，但不能阻止拥有审计文件与状态文件控制权的 root 重写整条链；`RemoteAuditSink` 是外接远端追加存储扩展点，本仓库未内置远端服务实现。
- **生产强制 HTTPS / mTLS + CRL**：`--mode production`（默认）强制 TLS 1.2+、必须配置 `--client-ca` 与 `--client-crl`，要求客户端证书并校验 CN 与 Token 所属 AgentID / 管理员 Subject 一致；证书过期、签发机构不可信、证书列入有效 CRL 均拒绝。CRL 必须有有效的 ThisUpdate/NextUpdate，签名者须为客户端叶子证书的直接签发 CA；错误签发者、篡改签名、过期或尚未生效的 CRL 均拒绝。CRL 在服务启动时加载为内存快照，更新 CRL 文件后**必须重启服务**才能生效；生产环境需建立 CRL 更新与重启流程。`--allow-insecure-http` 仅允许 `--mode development` 且只绑定 `127.0.0.1` / `::1`，生产模式禁止使用。`--mode development` 允许普通 HTTPS（不校验证书身份）与 loopback 明文 HTTP，但不允许自动降级生产。Agent `--token-file` 每周期重读，改文件即可不重启轮换；`--tls-insecure` 仅用于测试并启动告警。上报内容含命令行、进程链与内网地址，跨不可信网络必须启用 HTTPS。

### 本机演示（无需真实主机）

```bash
go run ./tools/genfixture -preset all -out ./testdata/fixtures
go build -o bin/linux_Sentinel_Sec .

# 终端 A（本机演示显式 development + loopback 明文 HTTP，仍强制管理端与 Agent 鉴权；每台 Agent 独立 Token）
./bin/linux_Sentinel_Sec server --mode development --listen 127.0.0.1:18080 --data ./testdata/server-data \
  --token web-demo-token-0123456789,tidb-demo-token-0123456789,app-demo-token-0123456789 \
  --admin-token admin-demo-token-0123456789 \
  --superadmin-token super-demo-token-0123456789 --allow-insecure-http

# 终端 B（三个 Agent 分别上报，各自 Token 首次绑定 AgentID）
./bin/linux_Sentinel_Sec agent --server http://127.0.0.1:18080 --token web-demo-token-0123456789 --once --id web-prod-01 \
  --root ./testdata/fixtures/host --state-dir ./testdata/agent-state/web-prod-01 --tags role=web,env=prod
./bin/linux_Sentinel_Sec agent --server http://127.0.0.1:18080 --token tidb-demo-token-0123456789 --once --id tidb-prod-01 \
  --root ./testdata/fixtures/db --state-dir ./testdata/agent-state/tidb-prod-01 --tags role=tidb,env=prod
./bin/linux_Sentinel_Sec agent --server http://127.0.0.1:18080 --token app-demo-token-0123456789 --once --id app-vm-01 \
  --root ./testdata/fixtures/container --state-dir ./testdata/agent-state/app-vm-01 --tags role=k8s-node,env=prod
# 打开 http://127.0.0.1:18080/ 查看（Basic Auth：admin / admin-demo-token-0123456789）
```

演示覆盖物理机失陷样本（`web-prod-01` 26 条活动异常）、干净的 MySQL/TiDB 虚机（`tidb-prod-01` 仅暴露面提示，不误报数据库进程）、K8s 宿主机外部发现 2 个容器（`app-vm-01` 5 条活动异常）。预期 KPI：纳管 3 / 活动异常 31 / 疑似被控制 2。

## 采集与检测能力

### 10 类巡检项

| 检查项 | 前缀 | 内容 |
|---|---|---|
| `account` | ACC | UID 0 后门账号、空口令、弱哈希、口令策略、sudoers（NOPASSWD / 可逃逸命令） |
| `ssh` | SSH | sshd_config（缺失项按 OpenSSH 默认评估）、authorized_keys/authorized_keys2 权限/近期变更/可疑 `command=`、sshrc 与 `~/.ssh/rc` 登录脚本 |
| `persistence` | PER | cron、systemd `.service`/`.timer`/drop-in Exec 与覆盖、rc.local/profile、`/etc/ld.so.preload`、PAM `pam_exec`（单类 systemd 文件上限 256；未覆盖 at 作业、systemd generator、镜像内持久化） |
| `process` | PROC | 已删除 exe、可写目录执行、挖矿进程名、反弹 Shell 命令行、LD_PRELOAD、监听端口与进程映射 |
| `behavior` | BEH | 进程树父子链、服务派生 Shell/下载工具/解释器内联代码；运行时 10s 快照差分 |
| `file` | FILE | SUID/SGID、`/etc` 全局可写、临时目录 sticky 位与隐藏目录、近期变更、可疑脚本 |
| `log` | LOG | 认证日志爆破/爆破后登录成功/未知账号登录、wtmp 二进制登录记录 |
| `kernel` | KRN | Rootkit 内核模块、模块与 `/sys/module` 不一致、ASLR/kptr_restrict/dmesg_restrict、PID 1 |
| `container` | CON | **宿主机侧**发现容器与连接/特权/挂载/环境变量名（仅名称）/资源；装进容器时自动切换容器内自检 |
| `service` | SVC | 服务角色识别（MySQL/MariaDB/TiDB/TiKV/PD/TiFlash/PostgreSQL/MongoDB/Redis/ClickHouse/ES/Web/MQ）、数据库进程 root 运行与端口对外暴露 |

每条发现含编号、等级、标题、目标、证据、建议、MITRE ATT&CK；评分满分 100（critical −25、high −10、medium −4、low −1）。

### 宿主机侧容器发现（容器零改造）

- **容器清单**：ID、名称、运行时、镜像（Docker API 可用时）、PID、启动时间、状态。
- **连接情况**：每个容器监听端口、ESTABLISHED / SYN_SENT 外联、远端 IP:端口与所属进程；识别反弹 Shell 与矿池端口，数据库业务端口不误报。
- **安全面与资源**：特权 CapEff、docker.sock、宿主机块设备/敏感目录挂载、host 网络/PID/IPC、root 运行；cgroup v2 内存用量/上限与 CPU 时间。
- **开销有界**：容器 ≤200、单容器 ≤2048 fd / 200 连接 / 30 挂载、Docker API 总预算 5s（超时回退 `/proc`）；全程只读 procfs/cgroup，不影响容器运行与性能。

| 容器数 | 采集耗时（Linux 估算） | 单份报告 JSON | gzip 后 | 5 分钟周期日均流量 |
|---|---|---|---|---|
| 10 | ~10–50 ms | ~15–30 KB | ~6–12 KB | ~2–3 MB |
| 50 | ~50–200 ms | ~60–120 KB | ~20–45 KB | ~6–13 MB |
| 200（上限） | ~0.2–1 s | ~200–400 KB | ~70–150 KB | ~20–43 MB |

### 入侵行为检测与入侵节点

- **统一事件模型**（`internal/model/behavior.go`）：`ExecEvent` / `FileEvent` / `NetEvent` / `ProcState`；进程身份 `ProcessKey = HostID + PID + StartTime`（`Incomplete=true` 表示无法确认启动时刻，绝不视为同一进程）；文件身份 `dev + inode`（`FileEvent.Dev` / `Inode` / `FileID()`），区分同路径删除重建；`ProcNode.StartTime` 在 `/proc` 进程链中保留，未确认时为 0；事件附 `Completeness`（`complete` / `unverified` / `expired`），不完整证据不伪装成完整；`LoginUID` / `SessionID` 保留 audit `auid` / `ses` 登录身份链路（过滤 `4294967295` 未设置哨兵），与进程 `uid` 分离，缺失时不猜测提权。
- **三路采集源**：
  - `/proc` 快照差分（进程树、父子链墓碑、容器归属 `ContainerRef`、命令与证据脱敏）；
  - **auditd 日志解析**（`internal/behavior/audit.go`）：execve/execveat、open/openat/openat2/unlink/rename/chmod、connect/accept/bind，按 `arch` 查表（x86_64/i386/aarch64），未知架构/syscall 计入 `Unsupported`；从 PATH 记录解析 `dev`/`inode` 作为文件身份并写入 `FileEvent` 与结构化证据 `file_id`；从 SYSCALL 解析 `auid`/`ses` 传播到三类事件与行为证据 `login_uid`/`audit_session`；无 auditd 自动降级并在 `collect_status` 标注不可用；规则模板见 `deploy/sentinel-audit.rules`；
  - **服务进程自身状态**（`procstate.go`）：仅对 Web/DB/缓存/中间件进程限量读取 `maps/fd/fdinfo/status`，发现异常 `.so`、可执行匿名映射/memfd、运行期身份/权限变化、写模式敏感文件；JIT 运行时（Java/V8/PHP）匿名可执行映射不误报 BEH-024。
- **规则体系**（`internal/behavior/rules.go`，BEH-001~035）：覆盖 Web/数据库服务派生 Shell、下载执行、解释器内联代码、可写目录执行、已删除 exe、反弹 Shell/挖矿、容器逃逸、隧道代理、Web 目录脚本落地、持久化篡改、敏感文件完整性基线偏离（BEH-032）、账户/权限文件写入且登录身份与进程身份不一致（BEH-033，附 `login_uid`/`audit_session` 证据）、主机时钟异常/事件时间不可信（BEH-034）、Agent 自身完整性/运行状态异常（BEH-035）等；auditd 与 `/proc` 快照按 `EventID` 与完整 `ProcessKey` 去重并优先保留 auditd 精确证据。
- **入侵节点状态机**（`incident.go`）：`EventID`（一次行为）→ `CorrelationKey`（主机+容器逻辑身份+服务）→ `IncidentID`（一次入侵）；状态 `open → ongoing → quiet → closed`，进程退出/容器消失/采集不完整/Agent 离线只转 `unknown`，**绝不自动 closed**；活动节点达上限不删除，超限通过 `incident_overflow` 告警。
- **误合并防护与关联置信度**（`incident.go`）：跨源去重与节点合并以完整 `ProcessKey` 为准；不同 `StartTime` 的同 PID（PID 复用）、未确认身份与已确认身份的同 PID、不同容器实例（容器重建后逻辑 `Key` 相同）均禁止合并。容器身份区分逻辑 `Key`（`runtime|pod|name`）与运行实例 `InstanceKey`（`runtime|pod|id`，由 cgroup 解析填充）；仅在双方该 PID 都未确认身份时允许进程链短窗弱重叠，无身份证据时只做同关联键时间窗弱关联。节点输出 `correlation_confidence`（`strong` / `weak` / `time_only`），Web 卡片对非 strong 关联显式标注；文件 `dev`/`inode` 纳入事件指纹与证据，避免同路径重建被当作同一文件。
- **Audit 真实性与覆盖率报告**（`collect_status.audit`、`collect_status.coverage`，`internal/agent/audit_health.go`）：Audit 专用状态区分 `healthy / partial / unavailable / overloaded / tampered / unknown / disabled`，按周期核验内核 enabled、auditd 运行、有效规则集与必需清单（含 x86_64/i386/aarch64 ABI）、`never`/冲突规则、backlog（≥80% 判过载）、内核 `audit_lost` 累计与增量，以及最近真实事件时间和游标推进时间；**日志存在、auditd 进程存在或无事件均不再单独判健康**。`audit_lost`（内核事件丢失）与 `audit_log_gap_bytes`（日志轮转/读取缺口字节）分别上报，不再互相替代。`coverage` 按 `audit / process / file / network / proc_state / persistence / sensitive_integrity` 模块给出 `configured / supported / effective / health / scope / gaps`，明确“没有发现异常 ≠ 没有攻击、没有能力观察 ≠ 安全”。可选 `--audit-probe`（配置 `audit_probe_enabled`）在允许测试的环境低频执行无害 `/bin/true <token>` 正向验证，确认测试事件真正从内核进入日志并可被 Agent 解析器还原；默认关闭，且不会推进 Agent 游标。内核状态逐字段给出有效性（`enabled_valid / backlog_valid / backlog_limit_valid / lost_valid`），缺失/不可读不得用 0 代表正常；有效规则核验分三步（读取是否成功 → 能否解析 → 与受控清单比较），`auditctl -l` 失败/权限不足/不可解析判 `unknown`，首次缺少规则判 `partial`，此前全部匹配而本次有效规则减少或存在冲突项才判 `tampered`；分别记录 `rule_file_digest` 与 `effective_rule_set_digest`（不得混用）、`rule_check_status`、`rule_check_time` 与原始 `rule_read_error`。
- **采集可信度**：`collect_status.health` 区分 `healthy / partial / degraded / overloaded / unavailable` 并给出 `health_reasons`（未知 syscall、轮转缺口、队列丢弃、内核 audit lost、预算截断、WAL/spool 异常等），明确“没有发现异常 ≠ 没有攻击”。
- **单次检测结果可信度**：`collect_status.confidence` 明确区分 `complete`（完整采集）/ `partial`（部分采集）/ `budget_skipped`（预算跳过：时间/数量/资源压力）/ `source_unavailable`（数据源不可用）/ `persist_failed`（发现了事件但尚未可靠保存），不把“未检查”解释成“安全”。
- **Agent 自身采集能力健康**（`collect_status.agent_health`）：`audit_last_read_at`、`audit_cursor_offset`、`wal_last_write_at`（重启后从已有 WAL 文件恢复）、`wal_pending` / `wal_oldest_wait_sec`、`wal_index_error` / `wal_quarantined_total` / `wal_quarantine_failed_total`、`spool_pending` / `spool_high_pending` / `spool_bytes` / `spool_high_dropped_total` / `spool_quarantined_total` / `spool_quarantine_failed_total` / `spool_delete_sync_failed_total`、`last_proc_snapshot_at` / `last_proc_snapshot_complete`（最近一次实际枚举的完整性，与当前轮 `SnapshotComplete` 分离）、`last_maps_check_at` / `last_fd_check_at`、`degraded_since` / `degraded_duration_sec`、`delivery_cleanup_uncertain`（**当前**清理状态：最近一次删除目录同步失败后尚无成功同步才为 true，后续成功即恢复；累计失败次数与 `last_cleanup_sync_failed_at` / `last_cleanup_sync_success_at` 仅作历史指标；WAL 写入阶段目录 fsync 失败与 ACK 删除后目录 fsync 失败拆分为 `wal_sync_failed_total` / `wal_ack_sync_failed_total`，不混同高危持久化失败）；`agent_health.sensitive_baseline`（审批人、信任锚、核验文件数/偏离清单、最近核验时间）；Web 主机详情新增“采集能力健康”面板。
- **敏感文件完整性基线**（`internal/agent/sensitive_baseline.go`，默认关闭）：需先执行 `--init-sensitive-baseline --baseline-approver <审批人>` 显式审批初始化，已存在基线拒绝覆盖以保留偏离证据；按独立周期有界读取（单文件 ≤1MB、单轮 ≤4MB / ≤32 文件）计算 SHA-256 与权限/属主，状态区分 `disabled / uninitialized / invalid / healthy / partial / mismatch`，缺失或损坏基线不伪造"未篡改"结论；偏离产生 BEH-032 并对同一内容去重告警。核验统一通过同一文件句柄完成 fstat → 有界读取 SHA-256 → 再次 fstat（Linux 使用 `O_NOFOLLOW`，拒绝符号链接；比较 dev/inode/size/mode/uid/gid/mtime/ctime），读取期间变化返回 `unstable` 且不判为正常；偏离比较覆盖内容与权限/属主/inode。状态拆分 `attempted_files / successful_files / failed_files / unstable_files / skipped_files / total_bytes / elapsed_ms`，受文件数、总字节、单文件大小、执行时间（默认 2s）与并发数（1）预算约束，预算耗尽报告 `partial` 不宣称全部正常。明确边界：**本地基线与哈希可由可同时修改基线的本机 root 绕过**，需配合远端可信锚或只读存储，非全量 FIM。
- **服务角色与短期例外**（`internal/config/service_roles.go`、`internal/behavior/servicepolicy.go`、`internal/agent/service_role_audit.go`）：`service_roles:` 采用与精简 YAML 解析器兼容的显式缩进块（支持行内/块列表），加载时严格校验并拒绝宽泛通配、无期限/超过 30 天例外、缺所有者/理由/时间、`0.0.0.0/0` 或仅用端口单值表达网络策略、非绝对路径/根目录等配置；可配置进程名、可执行路径、容器范围、允许子进程与命令特征、网络方向/协议/CIDR/端口、允许写入与动态库目录。**默认只观察**：未配置例外时不豁免任何事件，也绝不自动把新观察到的行为加入白名单；命中精确且未过期例外仅降一级并扣 20 分（最低 Low，保留完整证据与 `service_role_exception` 审计记录），BEH-029/032/033 永不降级。策略版本 + 规范化 SHA-256 摘要持久化核对，变更时产生 BEH-029 审计事件，`agent_health.service_roles` 暴露版本/摘要/生效与过期例外数及 `observe_only` 模式。
- **事件时间可信度**（`internal/agent/clock.go`）：`collect_status.clock` 分别上报墙上时间、`/proc/uptime` 单调时钟、`boot_id`、时间同步来源与状态（仅 `systemd-timesyncd` 正向标记判 `synced`；仅检测到 chrony/ntpd 进程时明确为 `unknown`，不推定已同步）、墙上与单调增量偏差（>5s 判 `jump_detected`，同一 boot 内才判定，重启不误报）、Audit 事件时间相对本机时间滞后/超前（超前 >60s 判 `future_event_time`）。跳变或未来事件时间产生 BEH-034（10 分钟冷却）并使采集健康降级为 `partial`；行为事件带 `time_source`（`audit_ts` / `agent_wall` / `agent_monotonic`），服务端在主机状态中记录 `server_received_at` 与 `clock_skew_sec`，与 Agent `sent_at` 分离。
- **Agent 自身安全检测与独立健康通道**（`internal/agent/selfcheck.go`）：二进制首次信任需发布签名（`--binary-pubkey` + `<binary>.sig`）、安装摘要（`--binary-trust-digest`）或管理员显式审批（`--approve-binary-sha256`，须与当前二进制一致）；三者皆无时标记 `first_seen_unverified` 并产生 BEH-035，**不会自动把当前二进制视为可信**。后续与可信基线不一致时，仅当发布签名/外部摘要有效且版本严格递增才允许升级；降级版本、同版本摘要变化拒绝启动；状态文件损坏保留原文件并标记 `trust_state_invalid`（拒绝自动重建），状态文件丢失进入未验证而非静默恢复可信。首次启动建立配置基线（≤4MB 有界读取），不一致产生 BEH-035；统计进程重启次数（实例 ID 变化）；检查 StateDir 是否为符号链接、Unix 语义下 world-writable 或不可写；主上报连续失败 ≥3 次标记 `upload_blocked`；汇总未生效/降级关键模块。`agent_health.self` 随采集健康上报，并通过独立轻量端点 `POST /api/v1/agent/health`（5s 超时客户端、≤64KB、不经过 WAL/Spool/异常/入侵链路）同步到服务端 `host.self_health` / `last_self_health_at`。边界：本地哈希基线无法抵抗可同时修改二进制与状态文件的本机 root；独立通道仍复用同一网络与凭据，网络整体阻断时无法送达，服务端可据 `last_self_health_at` 判断失联。
- **配置签名、防回滚与主机身份绑定**：`--config-pubkey` 启用 Ed25519 分离签名（`<config>.sig`，base64/hex），Agent 对同一份配置字节先验签再解析（避免 TOCTOU）；`config_version` 单调递增并持久化摘要到 `state-dir/config-trust-state.json`，低版本回滚、同版本内容变化、信任状态损坏均拒绝启动；未启用签名但 `config_version>0` 时仍执行单调防回滚。服务端在心跳与报告中把 Agent 身份与主机 `machine_id` 绑定，首次绑定后不一致直接拒绝更新并标记 `identity_state=mismatch`（fail-closed）；空 `machine_id` 兼容旧 Agent 并标记 `unbound`。配置信任结果随 `agent_health.self`（`config_version` / `config_signature` / `config_digest`）上报。边界：本地信任状态无法抵抗可同时修改配置/签名/状态文件的本机 root，生产应配合只读或远端受控公钥。durable ACK 语义保持既有实现：仅当入侵事件快照、主机快照与提交记录均落盘后才返回 `ack: "durable"`。

auditd 规则安装：

```bash
install -m 640 deploy/sentinel-audit.rules /etc/audit/rules.d/sentinel.rules && augenrules --load
```

## 高危事件可靠性链路

核心原则：高危事件先可靠落盘，再提交读取游标；只有服务端确认或本地可靠接管才 ACK；任何缺口显式计数告警。

1. **Audit 游标与轮转补读**（`internal/behavior/audit.go`）
   - 游标 `<state-dir>/audit-cursor.json`（临时文件 → fsync → 原子 rename → 目录 fsync），首次安装从文件末尾开始避免回放历史，重启后从游标续读补采停机期间事件；游标落盘失败返回错误且不推进内存偏移。
   - 轮转时保存旧文件 inode / 路径 / 偏移（游标 `rotations` 持久化）：旧文件尾部超过单轮上限（默认 1MB）时逐块多轮 Poll，**旧文件未读完前绝不读取新活动文件**；连续多次轮转按 modtime 从旧到新补读，文件改名后按 dev/ino 重新定位；旧文件缺失/打开失败累计 `LostBytes()` 与 `GapEvents()`，不把未读完误判为正常完成。
   - 增量事件按 `(timestamp, seq)` 组装（有界 `pending ≤256`、`emitted ≤4096`、TTL 30s），启用 EOE 时等 EOE 才输出；超长行/淘汰/超时均计数并计入健康原因。
2. **WAL 权威待发送队列**（`internal/agent/wal.go`、`auditpump.go`）
   - 高危事件先写 `<state-dir>/wal/`（结构化元数据 + sha256 + fsync + 原子 rename），**成功持久化后才按事件结束偏移提交游标**；部分失败只提交安全前缀——游标退到失败事件**起始偏移**，下轮重读并进入有界重试队列（1024），仍不可写时背压暂停读取；重试成功按 `EventID` 去重入队。
   - WAL 是高危事件的唯一权威待发送来源：内存队列只是缓存，`Replay` / `Drain` / `pollOnce` 自动按写入顺序分页补充（`Pending(limit, skip)` 每次只读一页 ≤256 条）；队列满或重启时多出来的事件不会滞留。
   - 写入使用**增量索引 + 组提交**（批量写文件后统一一次目录 fsync，不再每次全目录扫描）；批量 ACK 删除后统一同步目录；容量独立于普通 spool（默认 64MB，超限返回 `errWALFull` 并背压，**绝不淘汰已落盘高危事件**）。
   - **目录 fsync 失败必须上报**：`syncDir()` 返回 error；目录同步失败时 `WriteBatch` 返回 `persisted=0` 与错误（文件保留在索引中并标记 `dirty`，下次重试重新执行目录 fsync），audit 游标不推进、事件进入重试队列。
   - **损坏 WAL 不删除证据（统一隔离流程）**：`quarantine.go` 统一 WAL/spool 隔离：用 `Lstat` 判断文件实际类型（**符号链接只移动链接本身，不跟随、不读取目标内容**；Unix 用 `O_NOFOLLOW|O_NONBLOCK` 打开、Windows 用原生 `CreateFile(FILE_FLAG_OPEN_REPARSE_POINT)` 打开并通过 `GetFileInformationByHandle` 校验，打开后再 `f.Stat()` 确认是普通文件——即使 `Lstat` 与 `Open` 之间被并发替换为符号链接或 FIFO 也不会跟随或阻塞；非普通文件拒绝隔离保留原文件）→ 选择不冲突目标名（同时避开数据文件、`.meta.json` 与 `.tmp`，断开的符号链接也视为已存在；冲突时纳秒时间戳+原子序号+存在性检查循环）→ **原子 no-replace 移动**（Linux amd64/arm64 使用 `renameat2(RENAME_NOREPLACE)`；其他平台硬链接降级——目标存在时 Link 失败不覆盖，删除源文件失败时回滚隔离副本；不支持硬链接的文件系统直接返回失败保留源文件、累计 `quarantine_atomic_move_unsupported_total` 进入健康告警，**绝不退回有覆盖风险的 `os.Rename`**；目标在检查后被并发创建时重新选名重试）→ fsync 原目录 → fsync quarantine 目录 → **流式限量 SHA256**（单次最多 8MB，不再多读 1 字节；元数据区分 `sha256_read_bytes` 实际读取字节与 `sha256_bytes` 有效哈希字节，并用 `sha256_reason` 区分 `not_regular`/`file_replaced`/`permission`/`read_error`/`budget_exhausted`/`size_limit_exceeded`；任何打开/读取失败均标记 `sha256_incomplete=true` 且哈希为空，不误标为完整；**文件隔离优先于哈希取证**，哈希预算不足只缩短/跳过哈希，绝不阻止原子移动）→ 写 `.meta.json`（`O_EXCL` 临时文件 fsync + **no-replace** 原子 rename，已存在的元数据绝不覆盖，冲突改用唯一名称）→ fsync quarantine 目录。
   - **按文件系统维度的隔离冷却与错误分类**：Unix 用 `st_dev`、Windows 用卷名标识文件系统（`fsKey`）；移动失败区分 `unsupported`（5 分钟）/ `permission`（5 分钟）/ `readonly`（10 分钟）/ `cross_device`（1 分钟）/ `io`（30 秒）/ `other`（1 分钟）并分别冷却，一个文件系统不支持原子移动**不影响其他文件系统**正常隔离；冷却期间保留原始文件、容量索引与异常状态，通过 `perf.quarantine_move_errors` 上报各类错误计数；冷却表查询时顺带清理过期项、限制最大 256 个文件系统条目，并可通过 `QuarantineCooldownFSCount()` 统计当前冷却数量。
   - **隔离结果三态**（`QuarantineResult`）：`Moved=false, NotFound=false`（rename 前失败，文件仍在原目录）时**保留原索引与容量占用**、下轮/下次校准重试隔离；`Moved=true` 时从索引移除并保留隔离文件（后续 fsync/meta 失败计入 `*_quarantine_failed_total` 告警）；`NotFound=true`（文件已被外部/并发删除）时从索引移除并累计 `wal_missing_total` / `spool_missing_total`，不算隔离成功也不算正常 ACK。仅显式清理策略才删除隔离文件。
   - **重复 EventID 文件隔离失败**：不混入普通损坏事件逻辑，建立独立 `duplicate` 待重试索引项（计入实际容量、后续只重试隔离、**绝不作为正常事件输出**），隔离成功后释放容量。
   - **超大异常文件不读入内存**：WAL 启动扫描/读取前先按 `info.Size()` 判断，超过 `walMaxFileBytes` 标记 `oversized` 直接隔离；`spoolRead` 强制按 `DefaultSpoolMaxFileBytes` 限量读取（`LimitReader(max+1)`），spool 校准与补发同样先判大小；统计 `wal_oversized_total` / `spool_oversized_total`。
   - **隔离预算统一覆盖启动扫描与运行重试**（`quarantineBudget`）：WAL 启动索引扫描、`Pending` 隔离重试、spool 启动/校准扫描与补发共用同一套预算——单轮最多隔离 8 个文件（`walQuarantineRetryPerRound` / `spoolQuarantinePerRound`）、SHA256 读取总字节 ≤8MB（`*QuarantineHashBudgetPerRound`）、单文件哈希上限 8MB；**预算按真实 `SHA256ReadBytes` 精确扣减，不再按文件标称大小虚扣**；超预算文件仍移动隔离但跳过/截断哈希并标记 `sha256_incomplete`；超出数量预算的异常文件保留索引（计入容量），由后续轮次继续隔离，启动恢复优先保证 Agent 尽快可用。
   - **正常读取路径不绕过隔离预算**：`Pending` 正常事件循环发现损坏/解析失败文件只标记 `pendingQuarantine`，不在本轮直接隔离，统一交给下一轮独立隔离调度器（受数量/哈希预算与独立游标 `qCursor` 约束）；正常事件分页（`limit`）与异常隔离重试彻底分开。
   - **索引初始化失败可重试**：只有 `ReadDir` 成功后才置 `indexed=true`；失败返回错误并累计 `wal_index_failed_total`，后续访问重新尝试，绝不把初始化失败当作空 WAL。
   - 上报与本地暂存均失败时调用 `ReleaseHigh` 释放内存去重，WAL 保留并在下轮重新取出，杜绝“失败仍 ACK”。
   - 指标：`wal_pending` / `wal_pending_max` / `wal_bytes` / `wal_oldest_wait_sec` / `wal_write_failed_total` / `wal_read_failed_total` / `wal_corrupted_total` / `wal_retry_total` / `wal_capacity_percent` / `wal_near_full`（≥80% 预警并进入健康原因）/ `high_event_persist_failed_total` / `high_event_acked_total` / `audit_cursor_save_failed_total`。
3. **本地 spool 与每日备份**
   - `<state-dir>/spool/` 总容量 100MB、单文件 256KB、普通事件保留 7 天；写入 fsync + 原子 rename + **目录 fsync 检查**（失败返回错误并清理未确认文件），恢复按真实严重度与 `payload_hash` 校验。
   - **高危独立预算**（`spool_high_max_bytes`，默认 32MB）：先检查高危独立预算，满时**直接拒绝且不先淘汰普通事件**；高危写入只淘汰可丢弃的普通事件，**绝不淘汰其他未确认高危事件**；累计 `spool_high_dropped_total`（显式告警，不声称绝对不丢）。
   - **损坏/无法解析不删除、不永久积压**：校验失败文件移入 `<spool>/quarantine/`（统一隔离流程）并累计 `spool_quarantined_total`；隔离失败（文件仍在原目录）时保留容量索引（按高危保护、不参与淘汰）；补发时 payload hash 通过但 JSON 解析失败/结构不兼容的文件同样隔离（记录原因）——**所有 spool 隔离入口（含解析失败）统一经过本轮隔离数量/哈希预算**，预算耗尽时保留文件待下轮，不再 `continue` 无限重试；服务端暂时不可用才保留重试。
   - **批量删除目录同步**：补发成功删除文件后统一 fsync spool 目录一次（不逐文件同步），失败累计 `spool_delete_sync_failed_total`；服务端需对事件 ID / IncidentID 幂等以兜底重启后重复上报。
   - **责任交接清晰**：高危上报失败写入 spool 后**不 ACK WAL**；`/api/v1/agent/incident` 仅在 pending journal、事件快照、主机统计快照和 committed journal 全部完成持久化后返回 `ack: "durable"`。Agent 必须解析并确认该值才删除 spool、返回事件 ID 并 ACK 对应 WAL；HTTP 2xx、`ack: "received"`、缺少 ACK、格式错误或服务端错误均保留 spool/WAL。旧服务端不提供 durable ACK 时会安全地持续重试，不会误删本地证据。
   - **增量容量索引**：首次访问校验一次目录，之后写入/删除增量维护容量，按 5 分钟或 1024 次操作定期校准；单次写入最多淘汰 32 个普通文件，避免积压恢复时集中删除造成 I/O 尖峰。
   - `<state-dir>/baseline/YYYY-MM-DD.json` 每天写一份完整巡检报告、仅留本地 7 天；`anomalies.json` 持久化异常状态机；入侵节点待确认 ID 持久化，仅上报成功或 spool 成功才 ACK。
4. **异常优先上报与幂等**
   - 仅 `critical` / `high` 发现项与行为事件上报；指纹 `f-<hash>` / `b-<hash>` 去除 PID 与空白漂移，同指纹只报一次 `open`，连续 3 轮未再出现报一次 `resolve`；`event_id` 服务端幂等去重；上报体 >2KB 自动 gzip。

## 性能保护与业务影响控制

`internal/agent/resource.go` 统一 `ResourceManager`：周期采样 Agent 自身 CPU（用户/系统态）、RSS、Goroutine、队列、扫描耗时、procfs IO 工作量，以及**宿主机业务压力**——CPU、iowait、可用内存占比（`MemAvailable/MemTotal`，≤10%/5% 触发压力/严重）、PSI cpu/io `some avg10`、cgroup CPU 限流、Agent 磁盘写入增量、`monitor_overhead_ratio`（Agent CPU / 整机 CPU 容量）。进入降级需连续 3 次超限、恢复需连续 6 次正常，`critical → pressure → normal` 逐级恢复（滞回）：

| 模式 | 行为 |
|---|---|
| `normal` | 全量预算，按配置执行轻量识别与服务进程深检 |
| `pressure` | 缩小扫描预算/深检进程数/并发、maps/FD 独立周期翻倍、audit 单轮读取缩至 512KB |
| `critical` | 暂停非关键深检与 maps/FD 读取、暂停非紧急隔离/哈希/校准/清理（原文件与索引保留，恢复后继续）、保留旧基线，但**绝不停止 audit 核心采集与高危事件 WAL 持久化**，上报 `overloaded` |

- **统一后台任务调度与磁盘 I/O 预算**（`internal/agent/background.go`）：`backgroundScheduler` 将所有非关键后台任务纳入统一三态调度——NORMAL 全量；PRESSURE 缩减进程扫描数量/Worker/隔离与哈希预算（数量减半、哈希 1/4）、延迟非紧急目录校准与清理；CRITICAL 暂停全部非关键任务，仅保留核心 audit 采集与高危事件 WAL 持久化/必要补发（**不因资源降级静默丢弃高危事件**）。所有非关键后台任务通过 `backgroundLease` 在**同一把锁内完成检查与预留**（条目、读取字节、耗时），完成后按真实读取量/耗时结算并释放未用额度，失败/取消时释放全部预留，杜绝并发任务"先检查后读取"突破预算；核心高危 WAL 持久化不受非关键预算限制。单轮上限：目录条目 4096（PRESSURE 1/4）、读取字节 16MB（PRESSURE 1/4）、执行耗时 500ms（PRESSURE 1/4），每 1 秒自动开启新一轮。注意：500ms 为**单轮后台任务准入及累计耗时预算**，不是严格的单任务执行超时——单个正在执行的文件系统操作（如慢盘 fsync）不保证可被强制中断。任务开始前按剩余时间预算拒绝/延迟，长任务分批执行，记录延迟与超时次数；每个 `backgroundLease` 绑定预算轮次 `generation`，跨轮次结算只更新累计统计、不污染新一轮预算；长任务（WAL 隔离重试、spool 补发隔离）每轮按 `AllowMore()` 检查剩余时间预算并分批停止；**全局在途后台 I/O 并发上限**（默认 4，PRESSURE 减半）跨轮次生效：旧轮次慢磁盘操作未完成时，新轮次虽有预算也不得叠加并发，避免对业务磁盘造成叠加压力；不强行取消正在执行的文件系统操作。记录 `background_in_flight_tasks`（在途任务数）、`background_max_task_duration_ms`（最长单任务执行耗时）、`background_cross_generation_tasks_total`（跨轮次完成任务数）及跨轮次实际超时次数。冷却表上限 1024 个文件系统，在每周期采样时顺带清理过期项并上报 `quarantine_cooldown_capacity` / `quarantine_cooldown_active`；达到上限提前淘汰有效冷却项时累计 `quarantine_cooldown_evictions_total` 并记录 `quarantine_cooldown_evictions_recent_5m` / `quarantine_cooldown_last_eviction_at`，**健康告警仅依据最近 5 分钟淘汰**（一次历史淘汰不永久影响健康状态），且**淘汰不代表文件系统已恢复**，下次重试若仍失败会重新建立冷却。指标：`background_deferred_tasks_total` / `background_timeout_tasks_total` / `background_read_bytes_total` / `background_duration_ms_total` / `background_in_flight_tasks` / `background_max_task_duration_ms` / `background_cross_generation_tasks_total` / `quarantine_cooldown_evictions_total` / `quarantine_cooldown_evictions_recent_5m`。
- **RSS 语义统一**：`max_memory_mb`、`max_memory_percent × MemTotal`、`MemAvailable/4` 取最严格者为硬上限；`pressure_rss_mb` / `critical_rss_mb` 受硬上限约束并保证 `pressure < critical`。启动时打印实际生效的 RSS、宿主机阈值及 `max_proc_scan` / `max_proc_state_procs` / `max_workers` / `max_proc_scan_ms` / `proc_state_interval` / `maps_interval` / `fd_interval` 生效值。
- **两阶段限量扫描**（`internal/behavior/procstate.go`）：阶段一只读 `comm/stat` 轻量识别服务角色（`max_proc_scan` 限制枚举数量），阶段二仅对服务角色深检，每进程 ≤100ms、maps ≤1MB、FD ≤512、fdinfo ≤8KB、单轮 ≤64 个服务进程；`MaxAttempts`（默认 `2×MaxProcs`）单独限制进入深检流程的尝试次数（含退出/PID 复用/读取失败），进程频繁创建退出也不会产生扫描风暴。
- **真实有界 worker 池**：`max_workers`（1~8，默认 2）控制单轮并发深检，预算与 `MaxProcs` 名额在锁内按串行语义领取，不突破上限；worker 一轮结束即退出，无常驻 goroutine；panic 被 recover 转为失败原因。
- **maps / FD 独立周期**：`--maps-interval` / `--fd-interval` 按每进程到期时间分别调度，未到期沿用旧基线、不读对应文件、不计失败也不误判消失；身份/权限变化检查不受延后影响。
- **完整性优先**：`SnapshotComplete` 与 `DeepScanComplete` 分离，**只有 `SnapshotComplete=true` 才清理“枚举中已不存在”的进程基线**；调度先覆盖全部新进程再让历史高危插队，避免长期饿死。
- **进程读取失败不污染基线**：区分 `gone`（正常退出/PID 复用）、`permission`、`read`、`parse`、`truncated`、`timeout`、`panic`；`FailReasons` / `FailKinds` / `FailStreaks` 记录原因、分类和连续失败轮数；深检前后复验 `StartTime`，失败保留旧基线并跳过依赖规则 diff，绝不生成空状态覆盖。
- **优先级队列**：高危 4096、普通 2048，相互独立；普通队列满只限制普通事件入队（淘汰最旧普通事件并计入 `low_event_lost_total`），**不再因普通队列接近满载而停止读取 audit 日志**；只有高危事件持久化失败时才执行安全背压。

**合成负载基准**（`go test -run=^$ -bench=. ./internal/behavior`，Windows / i5-6300U / 合成 `/proc` 目录，仅验证相对开销，**不代表真实 Linux 生产环境数据**）：

| 场景 | 耗时/op | 内存分配/op |
|---|---:|---:|
| 500 进程快照，无预算 | 1011.7 ms | 35.2 MB |
| 500 进程快照，250 条目预算 | 41.3 ms | 1.96 MB |
| 200 进程容器归属，逐进程解析 | 182.6 ms | 542 KB |
| 200 进程容器归属，按 cgroup 缓存 | 75.9 ms | 238 KB |
| 64 服务进程深检，串行 / 4 worker | 81.4 ms / 55.1 ms | 约 4.63 MB 持平 |
| 暂停深检（CRITICAL） | 78 ns | 0 B |

## 上报与存储模型

中心化只存**异常与最新状态**，不存全量原始巡检报告（报告仅在被检机本地每日留一份）：500 台规模稳态约 5~30MB、日写入 <10MB。

- `data/hosts/<agent>.json`：最新主机画像、评分、在线状态、权威活动入侵数与被控制原因；心跳中的 Agent 入侵数只保存为 `reported_active_incidents` / `reported_unknown_incidents` 参考值，不覆盖服务端统计。
- `data/anomalies/<agent>.json`：异常记录（每台 ≤200 条，优先淘汰已恢复/超 30 天）+ 最近 300 个 `event_id` 幂等记录。
- `data/incidents/<agent>.json`：入侵节点时间线，单次上报 ≤100 节点、单节点证据序列化 ≤64KB（保证 UTF-8 完整，超限裁剪最旧证据）；每次事件上报和人工关闭采用 pending journal → incident 快照 → host 快照 → committed journal 的顺序。`data/incident-commits/<agent>.json` 记录服务端分配的事件提交序号、两份快照版本、incident 快照 SHA-256 和待恢复的 host 快照。只有完成整个顺序后才返回 `ack: "durable"`。启动时比较版本与摘要：若 pending 证明 incident 已写入但 host 尚未完成，会按 journal 中快照恢复 host 并完成提交；若能证明数据写入未开始则清除 pending、让 Agent 重试；其他不一致/缺失/损坏均拒绝启动。Agent 收到错误或无 durable ACK 时保留 spool/WAL 并幂等重试。
  - **父目录 fsync 失败（`errDirSync`）单独处理**：incident 快照 rename 成功但父目录 fsync 失败时，文件内容可读、SHA-256 也可能匹配 pending，但目录项尚未获得持久化保证。服务端在 pending 记录中显式标记 `incident_dir_sync_failed` 并继续返回 indeterminate 错误，不返回 durable ACK；恢复/重试时即使 SHA-256 匹配也**必须重新原子写入相同 incident 快照（含父目录 fsync）**，确认 incident、host、committed journal 三个持久化边界全部成功后才提交。进程在 rename 后、目录 fsync 前崩溃的窗口同样由该规则覆盖。
  - **服务端提交序号与 Agent 批次序号严格区分**：`event_commit_seq` 是服务端自增提交序号；`agent_seq` 单独记录 Agent 上报批次序号，并按实例分别维护 `confirmed_ranges`（已确认区间，自动合并相邻/重叠）、`missing_ranges`（当前缺失区间）、`highest_contiguous_agent_batch_seq`（从 1 开始的最高连续序号）、`last_confirmed_agent_batch_seq`、`gaps`（尚未补齐的缺口记录列表，保留发现时间，补齐后清除）与缺口计数/补齐计数。乱序批次（如 4、2、3 后再收到 1）不会长期停留在「最高连续 0」：区间补齐后连续序号自动推进到 4 且缺失清空；重复批次幂等去重、不重复告警。
  - **Agent 序号持久化与多实例支持**：Agent 将 `instance_id` 与已用批次序号原子持久化到 `<state-dir>/incident-seq.json`，重启后沿用同一实例与单调递增序号（不再每次启动换新实例），停机前 Spool 中未补发完的历史批次与重启后的新批次处于同一序号空间；Spool 中的每份 `IncidentReport` 自带实例 ID 与批次序号。服务端 `agent_seq.instances` 支持多个未完成实例并存：历史实例的迟到批次只更新自己的区间/缺口状态，不覆盖当前实例的摘要与完整性状态；旧 Agent 未上报序号时保持原状态。发现批次序号跳跃或缺口补齐时记录 `[server][INTEGRITY]` 数据完整性告警/日志。
  - **序号持久化失败即阻断新批次（不放行序号复用）**：`incident-seq.json` 采用独占临时文件 → 完整写入 → fsync 临时文件 → rename 原子替换 → **fsync 状态目录**；任一步失败（含父目录 fsync）都返回错误，只有持久化成功才推进 `incBatchSeq` 并发送该批次。持久化失败时该批次**不发送、不推进序号、不 ACK pending**，健康上报 `agent_health.incident_seq_state=sequence_persistence_failed`（附实例 ID、最后序号、累计失败次数与最近错误），采集健康评估将其计入降级原因并把 `confidence` 置为 `persist_failed`；持久化恢复后才打印恢复日志并继续正常序号上报。启动初始化实例/序号时若持久化失败则打印 `[agent] 初始化上报序号状态失败` 并拒绝启动（退出码 1），不再静默忽略。
  - **服务端序号区间/缺口有界跟踪（`tracking_degraded`）**：每实例已确认/缺失区间上限 64、每实例未补齐缺口上限 64、全局缺口上限 256。超限时标记 `tracking_degraded`（含原因、时间、触发次数、丢弃区间/缺口计数），保留首尾区间与最大确认序号，**不删除任何既有未补齐缺口**；首次降级或降级原因变化时写 `[server][INTEGRITY]` 日志并追加 `integrity.tracking_degraded` 安全审计记录（哈希链审计日志，绑定失败时告警），降级期间持续累计计数。`normalizeSeqRanges` 相邻合并改用 `r.From-1 == last.To`、`computeMissingSeqRanges` 与缺口检测处理 `MaxUint64` 边界，避免 `To+1` / `prevMax+1` 溢出。
  - **序号状态读取错误分类处理**：`loadOrInitIncidentSeq` 仅对 `os.ErrNotExist` 初始化新实例，并打印 `[agent][INTEGRITY] incident_instance_reset` 独立告警（同时上报 `agent_health.incident_seq_instance_reset=true` 并在采集健康中给出 `incident_instance_reset` 原因）；JSON 损坏/缺少实例 ID、权限不足、I/O 等读取错误均拒绝启动（退出码 1），不再误建新实例切换序号空间；损坏文件需人工核对后备份/移除。
  - **Pending Batch 持久化单元（序号与报告内容绑定）**：入侵节点批次先原子写入 `<state-dir>/incident-pending-batch.json`（独占临时文件 → fsync → rename → fsync 状态目录，`0600`），再持久化序号，最后推送；推送失败则写入 spool 并清除 pending，spool 也失败则保留 pending（不推进下一批次）。重启时若 pending 序号高于已持久化序号（崩溃窗口）先补持久化序号，再沿用同一序号与内容重试，避免序号已消耗但内容丢失产生真实缺口。健康上报 `agent_health.incident_batch_state`（`delivered` / `spooled` / `allocated` / `content_persist_failed` / `uncertain`）、`incident_batch_seq` 与错误；`content_persist_failed` / `uncertain` 计入降级与 `persist_failed` 置信度。损坏或实例冲突的 pending 文件改名保留现场并按 `uncertain` 告警；`--once` 模式下持久化失败/不确定会立即补发一次健康心跳并以退出码 2 标记完整性失败。
  - **服务端实例淘汰归档与恢复策略**：超过 32 个跟踪实例时不再直接删除证据，淘汰前写入 `archived_instances`（实例 ID、最后确认序号、最高连续序号、区间、未补齐缺口摘要、首次发现时间、淘汰时间与原因）；归档上限 128，超限只清理无未补齐缺口且未降级的旧归档，未解决完整性问题不删除；未补齐缺口保留在 `gaps` 中。已归档实例重新出现识别为历史实例恢复（`restored_instance_count`），不自动覆盖当前实例摘要，可补齐自身缺口；全新实例切换记录 `instance_switch_count` 与 from/to/at。实例切换、归档恢复、实例淘汰均写 `[server][INTEGRITY]` 日志与安全审计（`integrity.instance_switch` / `integrity.instance_restored` / `integrity.instance_evicted`）。
  - **Pending Batch 完整性锁定**：Pending Batch 读取失败（损坏/摘要或字段不一致）或实例冲突时进入批次完整性锁定状态（`incident_batch_locked`）：**不重命名、不覆盖、不删除原始 pending 文件**，禁止创建新批次、禁止推进序号，保留错误信息并持续通过健康上报 `incident_batch_state=uncertain` / `incident_batch_locked=true` 与 `incident_batch_lock_reason` 告警；仅人工核对修复或移除 pending 文件并重启后解除。`--once` 返回完整性失败退出码 2。
  - **序号文件缺失时的历史数据保护**：`incident-seq.json` 不存在时先检查 Pending Batch（含保留副本）与 Spool 中 `incident-*.json` 历史入侵批次；存在任一历史待确认数据则拒绝自动生成新实例并拒绝启动（`[agent][INTEGRITY] sequence_state_missing_with_pending_data`），需人工恢复序号文件或核对/移除历史批次后再启动；仅在无任何历史待确认数据时允许首次初始化并打印身份重置告警。
  - **Spool 批次确定性命名与摘要冲突检测**：入侵批次 Spool 文件名固定为 `incident-<instanceID>-<batchSeq>.json`；重复暂存同批次时校验 payload 摘要：一致则幂等复用原文件、不产生重复文件；摘要不一致或原文件损坏返回 `ErrIncidentBatchConflict` 且不覆盖，Agent 进入批次完整性锁定并告警，不依赖服务端幂等去重。
  - **状态目录独占运行锁**：启动时对 `<state-dir>/.agent-state.lock` 获取非阻塞独占锁（Linux `flock` / Windows `LockFileEx`），持有到进程退出；同一 StateDir 第二个 Agent 进程获取失败时打印 `[agent][INTEGRITY] state_dir_locked` 并拒绝启动，避免同时读写相同序号/Pending Batch/Spool 造成相互覆盖。
  - **归档记录摘要校验**：`archived_instances` 每条记录包含 `archive_digest`（对除摘要外字段的规范化 JSON 计算 SHA-256）；服务端加载 `incident-commits` 时校验提交记录与 pending 中的归档摘要，不一致拒绝启动（fail-closed）。普通 SHA-256 只能检测与可信摘要不一致，不能防止可同时修改数据与摘要的攻击者。
- 服务端业务快照与提交记录使用同目录独占临时文件，完整写入后 fsync 文件、原子 rename、再 fsync 父目录；临时文件权限为 `0600`，目标符号链接由 rename 替换链接目录项而不是跟随到其指向文件。校验与 rename 之间仍依赖数据目录权限边界，生产目录应仅允许运行用户/root 管理。该 SHA-256 用于识别崩溃恢复中的版本错配，不是独立信任锚，也不防止能同时改写数据目录和提交记录的 root 攻击者。生产目标 Linux；Windows 开发构建的目录同步遵从平台语义，不作为生产掉电持久性验证。
- 可选旧报告存储：`data/agents.json`、`data/index.json`、`data/reports/<agent>/<reportID>.json`（仅 `--full-report` 时产生）。
- 安全凭据与审计：`data/agent-credentials.json`（`0600`，仅存 TokenHash / Enabled / CreatedAt / UpdatedAt / LastSeen / RevokedAt / ExpiresAt / LastOperationID，不存 Token 明文）、`data/incidents/<agent>.json` 原子快照含事件关闭操作 ID、`data/security-audit.jsonl` + `data/security-audit.jsonl.state`（均 `0600`、哈希链、逐条 fsync，记录事件关闭与凭据管理操作；哈希链不等同于 root 不可篡改，远端存储需外接实现）。

### 业务数据损坏时的启动保护

服务启动会严格加载 `data/hosts/`、`data/anomalies/`、`data/incidents/` 与 `data/incident-commits/` 中的 Agent 快照/提交记录。文件读取失败、非普通文件、JSON 解析失败、必要数组结构缺失/类型错误、关键记录无效，或文件名 Agent 与文件内部 AgentID 不一致，都会报告具体文件路径和 Agent 标识并拒绝正常启动；不会把故障当作空数据，也不会以空 Store 接收后续上报并覆盖原文件。启动还会按 pending 记录校验提交序号、incident 摘要和两份快照版本，能够证明的中间状态才自动恢复，无法证明的状态 fail-closed。加载失败时原业务文件保留不动，其他 Agent 的文件也不会因启动失败而被批量重写。文件通过一次安全打开后，在同一文件句柄上完成类型检查与读取：Linux 使用 `O_NOFOLLOW`，Windows 拒绝重解析点，避免先检查路径、再打开读取期间被替换为链接的竞态。

遇到该错误时，应先停止重试写入并备份整个 `data/`（包括业务快照及 `security-audit.jsonl`、`.state`），根据日志定位文件后从可信备份恢复或由运维人员核对修复，再重新启动。不要删除损坏文件、清空审计日志或用空 JSON 替换证据。当前校验可发现结构损坏、关键字段错误和 Agent 身份错配；它不是业务快照的数字签名机制，无法单独证明一个语法和结构都有效的 JSON 内容未被有意改写。单独保存的摘要若与快照、审计链处于同一可写信任域，也不能抵御有权同时改写这些文件的攻击者；有意义的密码学完整性需要独立密钥/外部信任锚（例如受限密钥服务或远端不可变审计），需先明确威胁模型与密钥生命周期后再实施。

服务正常退出时，先停止接受新请求并执行 HTTP 优雅关闭；若 `Shutdown` 超时，会记录错误、强制关闭连接并等待已接收连接对应的 handler 全部结束，之后才停止存储 worker 并执行最终 Flush/Close。优雅关闭超时或最终刷盘失败均会导致非零退出，避免 handler 仍写存储时提前关闭数据层。incident worker 停止仅执行一次，但每次 `Shutdown` / `Close` 都会重新尝试失败快照；host 与 incident 脏状态保留到写盘成功。运维应依据报错中的 Agent 与路径检查磁盘空间/权限，并在重启前确认快照已恢复持久化。

## 服务端 API

所有管理端 API 与 `/`、`/index.html` **默认鉴权**（GET 不豁免）：未认证 401、角色不足 403。Agent Token 仅能调用 `/api/v1/agent/*`，且必须与请求体 `agent_id` 绑定；管理端支持 `Authorization: Bearer <token>` 或浏览器 Basic Auth（`用户名:Token`）。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/api/v1/agent/heartbeat` | Agent | 心跳（需 `Authorization: Bearer <token>`），Token 与 `agent_id` 必须一致 |
| POST | `/api/v1/agent/health` | Agent | 独立轻量健康通道：仅上报 Agent 自身安全状态与最小采集摘要，体积极小（≤64KB），不经过 WAL/Spool/异常/入侵链路；服务端保存 `self_health` 与接收时间 |
| POST | `/api/v1/agent/anomaly` | Agent | 上报异常事件（`open` / `resolve`），按 `event_id` 幂等 |
| POST | `/api/v1/agent/incident` | Agent | 上报入侵节点增量，按 `incident_id` 幂等、按 `event_id` 去重信号；只有事件及主机统计快照均持久化后才返回 `ack: "durable"` |
| POST | `/api/v1/agent/report` | Agent | 旧接口：完整报告上报（`--full-report` 调试用） |
| GET | `/api/v1/overview` | `admin`+ | 总览：在线/离线、疑似被控制、活动/已恢复异常、严重度分布、活动异常 Top |
| GET | `/api/v1/agents`、`/api/v1/agents/{id}` | `admin`+ | 主机列表 / 主机画像与该主机异常 |
| GET | `/api/v1/anomalies?status=&severity=&agent=&q=&limit=` | `admin`+ | 跨主机检索异常记录 |
| GET | `/api/v1/incidents?agent=&state=&severity=&q=` | `admin`+ | 跨主机检索入侵节点（open/ongoing/quiet/unknown/closed） |
| GET | `/api/v1/incidents/{id}?agent=` | `admin`+ | 单个入侵节点完整时间线 |
| POST | `/api/v1/incidents/{id}/close?agent=` | `superadmin` | 人工关闭（操作人取认证主体，独立审计，不删证据，新行为可重新打开） |
| GET | `/api/v1/agents/{id}/reports`、`/api/v1/reports/{reportID}?agent=` | `admin`+ | 历史完整报告（旧接口保留） |
| GET | `/api/v1/findings?severity=&check=&agent=&q=&limit=` | `admin`+ | 跨主机检索发现项（基于最新完整报告） |
| GET | `/api/v1/admin/credentials` | `superadmin` | 查看 Agent 凭据（仅 TokenHash 与状态，无明文） |
| POST | `/api/v1/admin/credentials/{register\|rotate\|disable\|enable\|revoke}` | `superadmin` | Agent 凭据注册、轮换、禁用、启用、撤销 |
| GET | `/api/v1/admin/audit?action=&actor=&limit=` | `superadmin` | 查询独立安全审计日志 |
| GET | `/` 、`/index.html` | `admin`+ | 内嵌展示页面（Basic Auth 登录） |
| GET | `/healthz` | 公开 | 仅返回 `status=ok` 与时间，不含任何安全数据 |

## 配置与参数

### Agent 参数

| 参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `--server` | `SENTINEL_SERVER` | `http://127.0.0.1:8080` | 服务端地址 |
| `--token` / `--token-file` | `SENTINEL_TOKEN` / `SENTINEL_TOKEN_FILE` | 空 | HTTP 仅开发可使用 `--token`；HTTPS 必须使用普通文件 `--token-file`（Unix 权限 0600，每次请求重读，读取失败不回退） |
| `--tls-ca` | `SENTINEL_TLS_CA` | 空 | 校验服务端证书的私有 CA（PEM） |
| `--tls-cert` / `--tls-key` | `SENTINEL_TLS_CERT` / `SENTINEL_TLS_KEY` | 空 | 客户端证书/私钥（mTLS，必须成对） |
| `--tls-insecure` | - | false | 跳过证书校验（仅测试） |
| `--id` | `SENTINEL_AGENT_ID` | 自动生成并持久化 | Agent 唯一 ID |
| `--root` | - | `/` | 扫描根目录；离线分析可指向采集包 |
| `--interval` / `--once` | - | `5m` / false | 采集周期（最小 10s）/ 只采集一次退出 |
| `--timeout` | - | `20s` | 上报 HTTP 超时 |
| `--state-dir` / `--spool-dir` | `SENTINEL_STATE_DIR` | `./sentinel-state` / `<state-dir>/spool` | 状态目录 / 失败暂存目录 |
| `--baseline-days` | - | 7 | 本地每日备份保留天数（0 关闭） |
| `--full-report` | - | false | 同时上报完整报告到旧接口（调试用） |
| `--config` | - | `config.yaml` | 巡检配置路径 |
| `--config-pubkey` | - | 空 | 配置签名校验公钥（Ed25519，32 字节/hex/base64/PEM）；启用后必须提供 `<config>.sig` 且 `config_version` 单调递增，拒绝回滚与同版本篡改 |
| `--binary-pubkey` / `--binary-trust-digest` / `--approve-binary-sha256` | - | 空 | Agent 二进制首次信任与升级校验：发布签名公钥（`<binary>.sig`）/ 安装阶段可信 SHA-256 / 管理员显式审批摘要（须与当前二进制一致）；无外部信任时标记 `first_seen_unverified`，不自动信任当前二进制 |
| `--tags` | `SENTINEL_TAGS` | 空 | 自定义标签，逗号分隔 |
| `--no-docker-api` / `--no-container-scan` | - | false | 关闭 Docker API / 关闭容器发现 |
| `--proc-watch` / `--proc-watch-interval` | - | true / `10s` | 进程树实时监控与快照间隔（高负载自动退避至 60s） |
| `--proc-state` / `--proc-state-interval` | - | true / 0 | 服务进程状态监测与深检周期（0 跟随 `--interval`） |
| `--maps-interval` / `--fd-interval` | - | 0 | maps / FD 独立检查周期（0 跟随深检周期） |
| `--audit` / `--audit-log` | `SENTINEL_AUDIT_LOG` | true / 取 `config.yaml` | auditd 事件采集与日志路径 |
| `--audit-rules-file` / `--audit-health-interval` | - | 取 `config.yaml` / `15s` | 有效规则清单核验路径与周期 |
| `--audit-probe` / `--audit-probe-interval` | - | false / `300s` | 受控端到端 Audit 采集正向验证（仅测试环境启用） |
| `--sensitive-baseline` / `--sensitive-baseline-interval` / `--sensitive-baseline-files` | - | false / `60s` / 默认清单 | 敏感文件完整性基线核验（逗号分隔文件清单，留空用默认清单；有界读取） |
| `--init-sensitive-baseline` / `--baseline-approver` | - | false / 空 | 按当前主机状态显式审批初始化基线后退出（审批人必填，拒绝覆盖既有基线） |
| `--perf` | - | true | 资源预算与三态自适应降级 |
| `--verbose` / `--no-color` / `--print` | - | false / false / true | 本地输出控制 |

服务端参数（production 强制凭据、TLS/mTLS 与 CRL；Token 长度 ≥16 字节，不允许弱口令、无鉴权或通过命令行/环境变量传递明文 Token；凭据必须从受控文件加载）：

| 参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `--listen` | `SENTINEL_LISTEN` | `:8443` | 监听地址 |
| `--data` | `SENTINEL_DATA` | `./data` | 数据目录（含 `0600` 凭据库与 `0600` 安全审计日志） |
| `--agent-credentials` | `SENTINEL_AGENT_CREDENTIALS` | 空 | 独立 Agent 凭据文件（每行 `agentID:token`，0600；启用后严格绑定） |
| `--token` / `--token-file` | `SENTINEL_TOKEN` / `SENTINEL_TOKEN_FILE` | 空 | HTTP 开发模式可用 `--token`；production 用普通文件 `--token-file`（首次上报自动绑定 AgentID） |
| `--admin-token` / `--admin-token-file` | `SENTINEL_ADMIN_TOKEN` / `SENTINEL_ADMIN_TOKEN_FILE` | 空 | HTTP development 可用 `--admin-token`；production 仅可用 `--admin-token-file`（0600） |
| `--superadmin-token` / `--superadmin-token-file` | `SENTINEL_SUPERADMIN_TOKEN` / `SENTINEL_SUPERADMIN_TOKEN_FILE` | 空 | HTTP development 可用 `--superadmin-token`；production 仅可用 `--superadmin-token-file`（0600） |
| `--tls-cert` / `--tls-key` | `SENTINEL_TLS_CERT` / `SENTINEL_TLS_KEY` | 空 | 生产必填，HTTPS 服务端证书与私钥（PEM） |
| `--mode` | `SENTINEL_MODE` | `production` | `production` 强制 HTTPS+mTLS；`development` 仅本机开发测试 |
| `--client-ca` | `SENTINEL_CLIENT_CA` | 空 | production 必填，开启 mTLS 并校验客户端证书 CN 与 Token 身份一致 |
| `--client-crl` | `SENTINEL_CLIENT_CRL` | 空 | production 必填：客户端证书吊销列表（PEM，校验签名与有效期；需同时配置 `--client-ca`） |
| `--allow-insecure-http` | - | false | 仅 `development` 模式且仅绑定 `127.0.0.1` / `::1` 时允许明文 HTTP |
| `--max-reports` / `--online-window` | - | `50` / `15m` | 历史报告保留数 / 离线判定窗口 |

### config.yaml

精简 YAML 子集，Agent 与服务端共用。基础巡检：`recent_days`、`log_days`、`max_file_size`、`max_findings_per_check`、`suid_dirs`、`recent_dirs`、`auth_log_files`、`suspicious_ports`、`whitelist_ips`、`whitelist_users`、`exclude_paths`、`enabled_checks`、`disabled_checks`。

| 分组 | 配置项（默认值） |
|---|---|
| 配置信任 | `config_version: 1`（单调递增；启用 `--config-pubkey` 时必填，回滚或同版本内容变化拒绝启动） |
| 行为与入侵节点 | `dedup_window_min: 5`、`quiet_after_min: 15`、`incident_window_sec: 60`、`audit_log: /var/log/audit/audit.log`、`audit_enabled: true`、`proc_state_enabled: true`、`max_events_per_container_per_min: 20`、`sensitive_baseline_enabled: false`、`sensitive_baseline_interval_sec: 60`、`sensitive_baseline_files: []`、`service_roles_version: v1`、`service_roles: []`（默认只观察；精确短期例外格式见 `config.yaml` 注释） |
| 资源预算 | `performance_enabled: true`、`max_proc_scan_ms: 150`、`max_proc_scan: 2000`、`pressure_rss_mb: 120`、`critical_rss_mb: 200`、`max_spool_per_round: 64`、`max_memory_mb: 128`、`max_memory_percent: 2` |
| 服务进程深检 | `max_proc_state_procs: 64`、`max_proc_maps_bytes: 1048576`、`max_proc_fds: 512`、`max_workers: 2` |
| audit 组装 | `audit_max_pending: 256`、`audit_max_emitted: 4096`、`audit_pending_ttl_sec: 30`、`audit_max_bytes_per_poll: 1048576` |
| Audit 健康核验 | `audit_rules_file: /etc/audit/rules.d/sentinel.rules`、`audit_health_interval_sec: 15`、`audit_probe_enabled: false`、`audit_probe_interval_sec: 300` |
| 本地 spool | `spool_max_bytes: 104857600`、`spool_high_max_bytes: 33554432`、`spool_max_file_bytes: 262144`、`spool_max_age_days: 7` |

## 部署与单机 CLI

- systemd：`deploy/sentinel-server.service`、`deploy/sentinel-agent.service`
- Docker / Compose：`deploy/Dockerfile`、`deploy/docker-compose.yml`（只部署服务端；Agent 直接装在物理机/虚拟机，不进入业务容器）

### 安全整改升级注意事项

1. 升级前备份服务端 `data/`（包含 `agent-credentials.json`、审计 JSONL 与 `.state` 文件）以及 Agent 的 `state-dir`；不要删除或重置权威凭据库。
2. production 使用权限受控的 Agent、admin、superadmin 凭据文件（普通文件；Unix 权限建议 `0600` 或更严格；文件和父目录由 root 或运行用户拥有，父目录不可被组/其他用户写）。服务端不再接受 production 明文 Token 参数或对应环境变量。
3. production 必须准备服务端证书、客户端 CA 与由客户端证书签发 CA 签名且当前有效的 `client.crl`；更新 systemd/Compose 参数，Compose 额外设置 `SENTINEL_CLIENT_CRL`。缺 CRL、CRL 过期或尚未生效时服务启动/客户端连接将失败，不会降级成普通 HTTPS。
4. Agent 连接 HTTPS 时必须改用 `--token-file`，Unix 文件权限需 `0600` 或更严格；命令行 `--token` / `SENTINEL_TOKEN` 被拒绝。凭据文件读取失败、为空、权限过宽或为符号链接时不会回退到明文 Token。
5. 重启后核对服务日志中的 `mode=production`、`HTTPS+mTLS`、`crl_revocation=true`；若审计 intent 恢复核对失败，服务会拒绝启动，先检查业务文件与 `security-audit.jsonl`/`.state`，不要手工清空审计文件。

兼容性变化：仅本机 development 模式可继续用 inline Token 与 loopback HTTP；原先 production 使用 raw Token 参数、普通 HTTPS（无 mTLS/CRL）或仅 HTTPS Agent Token 参数的部署必须迁移到凭据文件 + mTLS + CRL。

单机 CLI（不依赖服务端）：

```bash
sentinel scan                                  # 或直接 sentinel（兼容旧用法）
sentinel scan --json r.json --md r.md
sentinel scan --root /data/collect --only account,ssh,persistence
sentinel --list-checks
```

常用参数：`--root`、`--config`、`--json`、`--md`、`--out-dir`、`--only` / `--skip`、`--min-severity`、`--recent-days`、`--no-color`、`--verbose`。退出码：`0` 无高危及以上；`3` 存在高危/严重；`1` 运行错误；`2` 参数错误。

## 测试与验证

```bash
go test ./...
go vet ./...
GOOS=linux GOARCH=amd64 go build -o /tmp/sentinel .
GOOS=linux GOARCH=arm64 go build -o /tmp/sentinel-arm64 .
SENTINEL_SCALE_TEST=1 go test ./internal/behavior/ -run Scale   # 1000 进程真实文件系统测试
```

- 轮转相关测试依赖稳定 inode，在 Windows 上自动跳过；Linux 下补跑 `go test ./internal/behavior/ -run TestAuditRotation -v`。
- `go test -race ./...` 需在 Linux 上执行（本机 Windows 环境启动失败 `0xc0000139`）。
- 覆盖：游标提交失败与崩溃恢复、WAL 权威队列与容量/损坏指标、**目录 fsync 故障注入**、WAL/spool 损坏隔离（含元数据/SHA256/流式限量/同步失败）、超大异常文件不整体读入内存（哈希限量并标记不完整）、隔离失败保留索引与重试（Pending 与启动索引扫描）、启动扫描与运行重试统一隔离数量/哈希字节预算与独立游标、Pending 损坏文件延后至隔离调度器、硬链接降级删除源失败回滚副本、重复 EventID 隔离失败保留容量且不重复输出、WAL 文件外部缺失（`wal_missing_total`）、隔离目标名冲突与并发/断开符号链接不覆盖已有证据、spool 补发解析失败隔离、spool 删除目录同步与 `delivery_cleanup_uncertain` 恢复、WAL 写入/ACK 同步失败拆分、WAL 索引初始化重试与最近写入时间恢复、高危 spool 独立预算先检查不误淘汰普通事件、spool 增量索引校准与目录同步失败、普通队列满不阻塞高危读取、procstate 尝试次数上限与最近检查时间/快照完整性语义、Agent 自身健康状态与检测可信度、轮转多轮补读与缺口记录、PID 复用 Gone、失败分类与连续失败计数、宿主机压力降级、TLS/mTLS/Token 轮换、服务端证据裁剪与批量刷盘、worker 池等价性等。
- 安全专项：seed 不覆盖已撤销/禁用凭据、并发重复注册、临时文件创建/写入/fsync/rename/目录 fsync 故障注入、启用不复活过期 Token、管理员/Agent Token 冲突、敏感文件无符号链接与权限校验、事件关闭持久化失败回滚、intent 超过 500 条后仍可完成、审计失败拒绝关键操作、重启 Reconcile、审计哈希链篡改/截断检测、production 强制 mTLS + 有效 CRL、客户端证书身份绑定、HTTPS Agent Token-file 安全读取与禁止明文参数。

## 目录结构

```
linux_Sentinel_Sec/
├── main.go                         子命令分发: agent / server / scan
├── cmd/root.go                     单机 scan 模式
├── config.yaml                     巡检与性能配置
├── docs/intrusion-behavior-plan.md 入侵行为检测与入侵节点定位方案
├── internal/
│   ├── agent/                      Agent：周期采集、异常状态机、备份、心跳与上报、spool/WAL、资源三态降级、TLS
│   ├── server/                     服务端：HTTP API、异常/入侵节点存储、保留策略、Token/mTLS
│   ├── web/                        内嵌展示页面（index.html）
│   ├── sysinfo/                    系统画像、运行时判定、服务角色识别
│   ├── containers/                 宿主机侧容器发现与只读 Docker API
│   ├── behavior/                   进程树差分、规则、auditd 解析与轮转补读、服务进程深检、入侵节点状态机
│   ├── checks/                     10 类巡检项与可疑特征库
│   ├── model/                      数据结构（Finding / Report / AnomalyEvent / BehaviorEvent / IntrusionNode）
│   ├── fsutil/                     逻辑根目录与限量读取
│   ├── config/scan/report/         配置加载、巡检调度与评分、输出
├── tools/genfixture/               模拟主机生成器（host / db / container）
├── deploy/                         systemd 单元、Dockerfile、docker-compose、auditd 规则
└── testdata/                       演示数据与截图
```

## 边界与未完成项

- **只读判定**：不修改被检文件，不做数据库专项审计；结论需结合业务基线与人工复核，可用 `whitelist_ips` / `whitelist_users` / `exclude_paths` 压降误报。
- **离线 `--root` 模式**（含 Windows 分析机）：权限位类判定（SUID、全局可写、sticky、可执行位）与 `/proc/<pid>/fd` 符号链接不可用，会自动跳过并标注；完整结果请在 Linux 以 root 运行。
- **容器生命周期/资产台账**：容器重启/重建/消失事件、镜像资产清单不在本链路范围内；只关注运行中环境出现异常行为并定位入侵节点。
- **尚未实现**：管理端请求时间戳/唯一 ID 防重放与关键操作签名（当前依赖 HTTPS/mTLS + 独立凭据 + 独立审计；Agent 上报依赖 `event_id` 幂等与 WAL 重试，不因正常重试误判为攻击）；eBPF 采集；WAL 分段 append-only 文件（当前为每事件 JSON + 增量索引 + 组提交）；扫描任务统一退避入口（P1-7）；覆盖率盲区报告、误报抑制验证、长期稳定性与配置兼容性矩阵（P2）；MySQL/Redis/Nginx 真实业务压测、24h 稳定性、完整故障注入清单与 Linux 生产环境验收。
