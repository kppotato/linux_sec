# linux_Sentinel_Sec

Linux 主机安全巡检平台：**Agent（虚机 / 容器 / 数据库服务器通用）→ 服务端存储 → Web 展示页面**，同时保留单机 CLI 巡检模式。单二进制、零第三方依赖（仅 Go 标准库），可离线编译、内嵌展示页面无需外网资源。

![dashboard](testdata/screenshots/dashboard.png)

## 架构

```
┌──────────────────────── Linux 物理机 / 虚拟机（Agent 只装在宿主机上，容器内不装任何东西） ────────────────────────┐
│  sentinel agent（只读、非侵入、低开销）                                                                          │
│   ├─ 主机巡检   系统画像 / 运行时判定 / 10 类检查项（账号、SSH、持久化、进程、行为进程树、文件、日志、内核、容器、服务角色）        │
│   ├─ 容器外部发现 读 /proc/<pid>/cgroup 归组容器进程（docker / containerd / cri-o / podman / K8s Pod）              │
│   │              + 可选只读 Docker Engine API（GET，仅补齐镜像/名称/特权/端口映射）                                 │
│   ├─ 容器内连接   读 /proc/<pid>/net/{tcp,tcp6,udp,udp6}：监听端口、ESTABLISHED 外联、远端 IP:端口、所属进程         │
│   ├─ 容器安全面   特权 CapEff、docker.sock、宿主机块设备/敏感目录挂载、host 网络/PID/IPC、敏感环境变量名、root 运行   │
│   ├─ 容器资源     cgroup v2 memory.current/memory.max/cpu.stat（CPU 时间、内存占用）                               │
│   └─ 本地留存     每日完整巡检备份 <state-dir>/baseline/YYYY-MM-DD.json（保留 7 天，仅本地不传）；异常状态机 anomalies.json │
└───────────────────────────────────────────────┬─────────────────────────────────────────────────────────────────┘
                                                │ ① POST /api/v1/agent/heartbeat  每周期 ~100B 心跳（在线状态/评分/活动异常数）
                                                │ ② POST /api/v1/agent/anomaly    仅 critical/high 发现 + 行为事件；同指纹只报一次，连续 3 轮消失报 resolve
                                                │ ③ POST /api/v1/agent/report     （可选，--full-report 调试用）完整报告
                                                ▼
┌───────────────────────────── sentinel server ─────────────────────────────┐
│  REST API  /api/v1/overview · /anomalies · /agents · /agents/{id} · /agent/heartbeat · /agent/anomaly │
│  文件存储  data/hosts/<agent>.json（主机最新状态）· data/anomalies/<agent>.json（异常记录，每台 ≤200 条）│
│  Web 展示  KPI（纳管/活动异常/疑似被控制/已恢复）· 活动异常面板（严重度筛选+搜索）· 问题主机优先、正常主机折叠 │
│            主机详情抽屉：画像、活动异常（进程链/命令行/证据/建议/ATT&CK）、已恢复异常折叠；15s 自动刷新       │
└───────────────────────────────────────────────────────────────────────────┘
```

### 异常优先上报模型（本地每日备份 + 异常才上报 + 相同异常只报一次）

- **本地每日备份**：Agent 每周期完整巡检后，把当天第一份完整报告写到 `<state-dir>/baseline/YYYY-MM-DD.json`（当天只写一次不覆盖），自动清理 7 天前的旧备份（`--baseline-days`，默认 7，0 关闭）。备份只留在被检主机本地，不占用上报带宽与中心存储。
- **异常筛选**：只有 `critical` / `high` 级发现项和 `critical` / `high` 级行为事件进入上报候选；中低危只留在本地备份里。
- **指纹去重**：发现项指纹 `f-<hash>` 由「检查项 + 归一化目标（去掉 `pid=数字`、合并空白）+ 标题」生成；行为事件指纹 `b-<hash>` 由「规则 + 父进程名 + 子进程名 + exe + 归一化命令行」生成。编号/行号漂移、PID 变化不会产生新指纹。
- **状态机**：新指纹 → `open` 上报一次；下周期仍存在 → 只更新本地 `anomalies.json`（Count++），不再上报；连续 3 轮未再出现 → 上报一次 `resolve`（已恢复）；已恢复后再出现 → 重新 `open`。事件 ID 为 `action-fingerprint-UnixNano`，服务端按 `event_id` 幂等去重，重发不会重复计数。
- **失败补发**：心跳/异常上报失败时写入 `<state-dir>/spool/anomaly-*.json`，下周期自动补发；上报体 >2KB 自动 gzip。
- **心跳**：每周期一条约 100B 的 `heartbeat`（AgentID、主机名、版本、标签、运行时、评分、活动异常数、触发原因），用于在线状态与主机卡片；即使无异常也发。
- **服务端存储**：每台主机一个 `hosts/<agent>.json`（最新画像与统计）+ 一个 `anomalies/<agent>.json`（异常记录），每台最多保留 200 条（优先淘汰已恢复、超过 30 天 TTL 的记录），每台记录最近 300 个已处理 `event_id` 做幂等。500 台规模下稳态约 5~30 MB、日写入 <10 MB。
- **疑似被控制判定**：存在活动异常且命中失陷信号（行为规则，或标题含后门 / 反弹 Shell / 挖矿 / 特权模式 / docker.sock / 内存马 / 无文件 / 已删除 / LD_PRELOAD / Rootkit / 内核模块 / 隐藏 / UID 0 / 非法 / 未授权）时，主机标记 `compromised` 并列出原因；页面优先展示。旧全量报告接口 `/api/v1/agent/report` 仍保留（`--full-report` 开启时上报），用于排查。

### 入侵行为检测与入侵节点（v1.1）

在"异常优先上报"之上，补齐了**行为监测 → 入侵节点定位**链路：

- **统一事件模型**（`internal/model/behavior.go`）：`ExecEvent`（进程执行）、`FileEvent`（文件操作）、`NetEvent`（网络连接）、`ProcState`（服务进程自身状态）；进程身份统一为 `ProcessKey = HostID + PID + StartTime`，避免 PID 复用误合并。
- **采集源**（纯 Go 标准库，无第三方依赖）：
  - `/proc` 快照（宿主机 10s、容器进程按 cgroup 归属）；
  - **auditd 日志解析**（`internal/behavior/audit.go`，可选增强）：`execve`、`openat/unlink/rename/chmod`（仅写/改操作，区分成功与失败）、`connect`；无 auditd 时自动降级为 `/proc` 快照，并在心跳 `collect_status` 中显式标注 `audit/file/network` 源 `unavailable`；
  - **服务进程自身状态**（`procstate.go`）：只对 Web/DB/缓存/中间件进程采集 `/proc/<pid>/{maps,fd,fdinfo,status}`，diff 发现新增异常 `.so`/模块（BEH-023/026）、可执行匿名映射/memfd（BEH-024）、运行期 UID/EUID/CapEff 变化（BEH-025）、写模式打开敏感文件（BEH-021）。
- **行为上下文**：容器归属（`/proc/<pid>/cgroup`，事件带 `ContainerRef` 与逻辑身份 `ContainerKey`）、父链墓碑（父进程先退出仍可还原 `nginx → sh → curl`）、服务角色识别、命令行/证据统一脱敏（`Redact`，口令/Token/Authorization/长 Base64 等）。
- **规则体系**（固定规则 ID，`internal/behavior/rules.go`）：BEH-001~031，区分入口信号/行为信号/文件/网络/服务自身/采集健康；新增容器内异常派生（BEH-012）、容器逃逸（BEH-018）、隧道代理（BEH-019）、服务进程敏感文件写入（BEH-021）、服务进程异常外联（BEH-022）、Web 目录脚本落地（BEH-027）、持久化文件异常修改（BEH-028）、敏感路径异常写入（BEH-030）等。
- **入侵节点聚合与状态机**（`incident.go`）：`EventID`（一次具体行为）/ `CorrelationKey`（主机+容器逻辑身份+服务）/ `IncidentID`（一次具体入侵）三层分离——同一容器不同时间的两次攻击是**两个独立 Incident**，通过 CorrelationKey 关联历史；容器重建（实例 ID 变、逻辑身份不变）仍可关联。状态 `open → ongoing → quiet（暂未发现后续行为，未确认解决）→ closed（人工/明确处置）`；进程退出、容器消失、采集不完整、Agent 离线只能转 `unknown`，**不得自动 closed**；高危事件不因限流丢弃，重复发生保留每次 EventID/时间/证据。
- **采集健康**：心跳携带 `collect_status`（进程/文件/网络/audit/ebpf 源状态、`collect_degraded`、`lost_events`、`last_success_time`），服务端在主机卡片与详情展示"监测降级"。
- **Agent 参数**：`--audit-log`（auditd 日志路径，默认取 `config.yaml` 的 `behavior.audit_log`）、`--audit`（默认开启，日志不可用自动降级）、`--proc-state`（默认开启服务进程自身状态监测）、`--maps-interval` / `--fd-interval`（maps 与 FD/fdinfo 独立检查周期，默认跟随深检周期）。
- **auditd 规则模板**：`deploy/sentinel-audit.rules`（`install -m 640 ... /etc/audit/rules.d/sentinel.rules && augenrules --load`）。
- **新增接口**：`POST /api/v1/agent/incident`（入侵节点增量上报，按 `incident_id` 幂等、按 `event_id` 去重信号）、`GET /api/v1/incidents?agent=&state=&severity=&q=`、`GET /api/v1/incidents/{id}?agent=`、`POST /api/v1/incidents/{id}/close?agent=`；Web 页面新增"入侵节点"面板（入口服务、进程链、文件/网络/证据、状态与人工关闭）。
- **配置**（`config.yaml`）：`dedup_window_min`、`quiet_after_min`、`incident_window_sec`、`audit_log`、`audit_enabled`、`proc_state_enabled`、`max_events_per_container_per_min`。
- **可靠性细节（代码评审修复）**：
  - audit 解析按 `arch` 查表（x86_64 / i386 / aarch64），未知架构/未知 syscall 计入 `Unsupported` 并在采集状态中提示，不静默忽略；`openat2` 无法确定写入属性时标记 `operation=unknown`，不产生高危告警。
  - audit 游标持久化到 `<state-dir>/audit-cursor.json`：首次安装从末尾开始避免回放历史，重启后从游标续读补采停机期间事件；记录 `dev/ino` 检测日志轮转。**轮转旧文件按队列补读**：保存旧文件 inode/路径/读取偏移（游标 `rotations` 持久化，重启后继续），旧文件尾部大于单轮上限时多轮 Poll 逐块读取，旧文件未全部消费前不读取新活动文件；连续多次轮转按 modtime 排序从旧到新补读，文件被改名后按 dev/ino 重新定位；旧文件被提前删除或无法打开时累计 `LostBytes()` 与 `GapEvents()` 缺口计数（不把未读完误判为正常完成），再继续采集新文件。单轮读取上限默认 1MB，游标在事件进入队列后才提交；后台 1s 增量消费（普通队列 90% 时背压不丢事件；WAL 持久化失败时同样暂停读取并保持游标不推进）。事件起始/结束偏移均为绝对日志偏移；高危事件 WAL 失败时游标最多提交到失败事件的**起始偏移**（未知时退回已提交偏移），下轮重读该事件并进入有界重试队列（上限 1024），重试成功后按 `EventID` 去重入队，避免重复上报。
  - audit 事件 ID 含 `arch + 时间戳 + seq + syscall + 对象`，同一进程同一毫秒的多个操作不会碰撞；与事件指纹分离。
  - 服务进程自身监测：Java/V8/PHP 等 JIT 运行时的匿名可执行映射不误报 `BEH-024`（memfd 特征仍告警）；首次观察即对可疑 `.so`/插件、写模式敏感文件、非 JIT 匿名可执行映射告警，避免"先注入后启动 Agent"的盲区。
  - 入侵节点达上限只淘汰已关闭节点并归档到 `<state-dir>/incidents-archive.jsonl`；`open/ongoing/quiet/unknown` 活动节点绝不静默删除，超限通过 `collect_status.incident_overflow` 告警。
  - 网络事件支持 `connect`（出站）、`accept/accept4`（入站）、`bind`（监听），区分成功/失败，并通过 `/proc/<pid>/fd/<fd>` 反查 socket inode 识别 tcp/udp（`ResolveNetProto`）。
  - 进程身份一致性：`ProcessKey` 支持 `Incomplete` 标记，audit 事件通过 `EnrichProcessKeys` 从 `/proc/<pid>/stat` 补齐 `StartTime`；进程已退出等无法确认 StartTime 时不参与按身份的跨源合并。`IncidentTracker.Feed` 按 `EventID` 与「完整 ProcessKey + 规则 + 2s 窗口」去重，auditd 与 `/proc` 快照重复上报只记一次信号，并优先保留 auditd 精确证据。
  - audit 跨批事件组装：增量读取以 `(timestamp, seq)` 为键维护有界 `pending`（≤256）/ `emitted`（≤4096）缓存与 30s TTL；日志启用 `EOE` 结束标记时只在 EOE 到达后输出完整事件，避免 2MB 读取边界或轮转把一条 SYSCALL/PATH/EXECVE/EOE 事件拆开误报；未启用 EOE 的旧日志按原有即时输出语义处理。
  - 采集可信度分级：`collect_status.health` 区分 `healthy / partial / degraded / overloaded / unavailable` 并给出 `health_reasons`（未知 syscall、轮转缺口、队列丢弃、内核 audit lost、预算截断、spool 淘汰等），明确“没有发现异常 ≠ 没有攻击”。Linux 下启用 `--perf` 时 Agent 自动设置 `nice=10`，业务优先于监控进程。
- **说明**：容器重启/重建/消失等生命周期事件、镜像/资产台账不在本链路范围内；本链路只关注"运行中环境出现异常行为并定位入侵节点"。

### 非侵入与性能保证

- **不进入容器**：Agent 只装在物理机 / 虚拟机上，容器内无需安装任何进程、无需改镜像、无需重启容器。
- **只读采集**：仅读取 `/proc`、`/sys/fs/cgroup`、`/etc` 等只读接口与文件；不 ptrace、不 exec 进容器、不写容器文件系统、不调用任何容器变更接口；Docker API 只做 `GET` 查询。
- **有界开销**：单文件读取上限 8MB；容器数量上限 200；每进程最多读 512 个 fd、**单容器合计最多 2048 个 fd**；每容器最多记录 200 条连接、30 条挂载；Docker API 总预算 5 秒（列表 + inspect 共享，超时保留已取结果并回退 `/proc`）；默认每 5 分钟采集一次，单次采集毫秒~百毫秒级（多容器场景见下方评估）。
- **上报压缩**：报告 JSON 超过 2KB 时自动 gzip（实测压缩后约为原体积的 31%~46%），服务端按 `Content-Encoding: gzip` 自动解压，兼容未压缩客户端；解压后同样限制 32MB。
- **进程树实时监控（行为层）**：默认每 10 秒读一次 `/proc/<pid>/{stat,status,cmdline}`（每进程 3 个小文件，cwd 仅在 Shell/工具进程上读取），内存中只保留上一轮 map + 事件环（≤512 条），**差分出新进程才套规则，仅 critical/high 异常事件进入异常上报队列（同指纹只报一次）**，正常主机只发 ~100B 心跳；单轮耗时 >200ms 自动翻倍间隔（上限 60s），连续 3 轮 <50ms 恢复；`--proc-watch=false` 可关闭。
- **可降级**：`--no-docker-api` 完全不用 Docker socket；`--no-container-scan` 只巡检主机自身；`--proc-watch=false` 关闭进程树实时监控；`--skip` / `--only` 可关闭任意检查项；容器多或宿主机繁忙时可把 `--interval` 调到 10m~15m。

**多容器性能与数据量评估（实测，见 `internal/containers/scale_test.go`）**

| 容器数 | 采集耗时（Linux 估算） | 单份报告 JSON | gzip 后 | 5 分钟周期日均流量（gzip） |
|---|---|---|---|---|
| 10 | ~10–50 ms | ~15–30 KB | ~6–12 KB | ~2–3 MB |
| 50 | ~50–200 ms（Windows 测试环境实测 0.4–0.5 s） | ~60–120 KB | ~20–45 KB | ~6–13 MB |
| 200（上限） | ~0.2–1 s | ~200–400 KB | ~70–150 KB | ~20–43 MB |

- 单容器序列化体积实测约 1.0 KB（5 条连接 / 3 条挂载 / 2 个敏感变量名），50 容器合计 50.7 KB；内存分配约 9 MB/次（瞬时，GC 回收）。
- 最坏情况：容器内进程/fd 极多时由 2048 fd/容器 + 200 连接/容器 + 200 容器封顶，单轮采集上限约 40 万个 readlink，约 1–2 秒；Docker API 最坏 5 秒后自动放弃。
- 对容器的影响：全程只读 procfs/cgroup，不 ptrace、不 exec、不发信号、不写容器文件系统，仅短暂共享宿主机 CPU 与页缓存；建议避开业务高峰，或把周期调到 10m。

### 性能优先 P0 保护（资源预算与自适应降级）

- **统一 ResourceManager**（`internal/agent/resource.go`）：周期性采集 Agent 自身 CPU（`/proc/self/stat`）、RSS（`/proc/self/status`）、Goroutine 数、队列长度/丢弃数、扫描耗时、内核 `audit_backlog` / `audit_lost`，以及**宿主机业务压力指标**（`/proc/stat` 宿主机 CPU 使用率与 iowait、`/proc/pressure/{cpu,io}` PSI avg10、cgroup v1/v2 CPU 限流、`/proc/self/io` Agent 磁盘写入增量、`monitor_overhead_ratio`），按 `normal / pressure / critical` 三态管理；进入降级需连续 3 次超限、恢复需连续 6 次正常（滞回，且 `critical → pressure → normal` 逐级恢复）。Agent 自身占用不高但宿主机 CPU/I/O 繁忙时同样触发压力降级；`pressure` 降低深检并发与 `maps/FD` 检查频率（周期翻倍），`critical` 暂停非关键深检但**绝不停止 audit 高危事件采集与 WAL 持久化**。
- **按需深检**：`maps/fd/fdinfo` 只在 `NORMAL/PRESSURE` 下按预算执行，`CRITICAL` 暂停并保留已有基线（恢复后不会误报为新增映射）；`--proc-state-interval` 可独立降低深检频率，`--maps-interval` / `--fd-interval` 可分别控制 maps 与 FD/fdinfo 的检查周期（未到期部分沿用旧基线、不读取、不误判消失）。
- **有界扫描预算**（`internal/behavior/budget.go`）：`/proc` 快照与容器归属解析受时间 + 条目双上限约束；同 cgroup 进程的 `ContainerRef` 按 cgroup 内容缓存，避免逐进程重复读 `root/etc/hostname`；巡检目录遍历 `WalkOptions.MaxEntries` 默认 20000。
- **服务进程自身状态两阶段深检**（`internal/behavior/procstate.go`）：阶段一只读 `comm/stat` 轻量筛选服务角色，普通进程不消耗深检预算；阶段二仅对服务角色做 `maps/fd/fdinfo/status` 深检，使用 `budget.Deadline()` 逐阶段检查截止时间、单进程最多 100ms、maps 上限 1MB、FD 上限 512、单轮最多深检 64 个服务进程；单进程深检由有界 worker 池并发执行（默认 2 个 worker，可配置 `max_workers`，上限 8；压力模式自动减半，critical 暂停深检），预算与 `MaxProcs` 名额在锁内按串行语义领取，并发不突破资源上限。调度按「新启动高危服务 → 历史高危服务插队 → 新启动普通服务 → 长期未检查服务」分层并受名额与总预算约束，轮转起点持续推进，避免高 PID 服务进程长期饿死。Go 普通文件读取无法强制中断，因此以“分阶段截止时间 + 读取大小/条目上限”控制实际耗时，并记录 `TimedOut` 与 `Truncated`。**只有 `Complete=true` 的完整扫描才清理历史基线**；被预算/数量截断时保留未检查进程的旧基线，避免误判退出后下轮重新“首次观察”造成重复告警。
- **本地 spool 磁盘容量保护**（`internal/agent/spool.go`）：总容量 100MB、单文件 256KB、普通事件保留 7 天；容量不足时“普通优先、最旧优先”淘汰，高危事件（`incident-*` 与 Critical/High 异常）优先保留，仍不足时记录 `spool_dropped_total` 并在 `collect_status.perf` / `health_reasons` 中显式上报，绝不静默占满业务磁盘。
- **优先级有界队列**（`internal/agent/auditpump.go`）：Critical/High 队列 4096、普通队列 2048；队列接近 90% 时暂停消费且不提交 audit 游标；溢出优先淘汰普通事件，记录 `event_queue_dropped_total`，与内核 `audit_lost_total` 严格区分。
- **可观察性**：心跳 `collect_status.perf` 上报全部指标与降级原因，Web 主机卡片显示 `Agent 正常/资源压力/严重压力 · RSS · CPU`；`--perf=false` 或 `performance_enabled: false` 可关闭自适应降级（仅保留静态上限）。
- **新增参数/配置**：`--perf`、`--proc-state-interval`、`--maps-interval`、`--fd-interval`；`config.yaml` 的 `performance_enabled`、`max_proc_scan_ms`、`max_proc_scan`、`pressure_rss_mb`、`critical_rss_mb`、`max_spool_per_round`、`max_workers`。

**合成负载基准对比**（`go test -run=^$ -bench=. ./internal/behavior`，Windows / i5-6300U / 合成 `/proc` 目录，仅用于验证相对开销，**不代表真实 Linux 生产环境的 CPU/RSS/QPS 数据，生产压测尚未验证**）：

| 场景 | 耗时/op | 内存分配/op | 说明 |
|---|---:|---:|---|
| 500 进程快照，无预算 | 1011.7 ms | 35.2 MB | 旧行为，进程数与文件数无前置上限 |
| 500 进程快照，250 条目预算 | 41.3 ms | 1.96 MB | 约 24× 更快、18× 更少分配（压力下） |
| 200 进程容器归属，逐进程解析 | 182.6 ms | 542 KB | 旧行为，每进程重复读 `cgroup` + `hostname` |
| 200 进程容器归属，按 cgroup 缓存 | 75.9 ms | 238 KB | 约 2.4× 更快、56% 更少分配 |
| 20 个服务进程 maps/fd 深检 | 73.6 ms | 1.49 MB | NORMAL 模式 |
| 暂停深检（CRITICAL） | 78 ns | 0 B | 保留基线，几乎零开销 |

### 生产稳定性加固（P0/P1）

以"长期稳定运行、性能与业务优先"为目标，补齐了扫描完整性、高危事件可靠性与可观测性：

- **真正的限量读取与两阶段扫描**（`internal/behavior/procstate.go`、`internal/fsutil/root.go`）：阶段一只读 `comm/stat` 识别服务角色，普通进程不消耗深度预算；阶段二仅对服务角色按轮转起点 + 新进程优先顺序深检。`maps` 通过 `ReadBytesLimit(max+1)` 限量读取（默认 1MB），FD 目录通过 `ReadDirNamesLimit(max+1)` 限量遍历（默认 512），`fdinfo` 独立上限 8KB，各阶段与 `readlink`/容器归属解析前均检查截止时间与单进程预算。不完整快照标记 `MapsIncomplete` / `FDIncomplete` 并沿用旧基线，绝不据半份快照判定映射/FD 消失。
- **扫描完整性与覆盖率**（`ProcScanResult` / `collect_status.perf.proc_scan`）：区分 `Complete` / `Truncated` / `Partial`，统计 `total_processes`、`service_processes`、`deep_scanned`、`skipped`、`failed`、`max_unchecked_sec`、`fail_reasons`。**只有 `Complete=true` 的完整扫描才清理未出现进程的历史基线**；预算耗尽或读取失败时保留未检查进程基线。覆盖率口径仅指服务进程 `maps/fd/fdinfo` 深度检查，不代表整体安全覆盖率。
- **高危事件可靠落盘后再提交游标**（`internal/agent/auditpump.go`、`internal/agent/wal.go`）：高危队列溢出不再淘汰旧高危事件；每条高危事件先写入 `<state-dir>/wal/`（结构化元数据 + sha256 + fsync + 原子 rename），持久化成功后才按事件结束偏移提交 audit 游标；部分持久化失败只提交安全前缀——游标退到失败事件的**起始偏移**（不能提交结束偏移，否则重启后会跳过该事件），失败事件进入有界内存重试队列（1024），WAL 仍不可写时下一轮直接背压暂停读取、不推进游标并通过 `lastErr` 上报降级；重试成功后按 `EventID` 去重入队，避免重读导致重复上报。**WAL 是高危事件的权威待发送队列**：内存队列只做缓存，每次 `Drain` 后自动按顺序从 WAL 分页补充下一批（`Pending(limit, skip)` 每次只把一页 payload 读入内存），启动 `Replay` 也分页恢复，队列满或重启时多出来的事件不会永久滞留；WAL 写入使用**增量索引 + 组提交**（不再每次扫描整个目录并逐文件校验 SHA256；批量写文件后统一一次目录 fsync），容量独立于普通 spool（默认 64MB，超限返回 `errWALFull` 并背压，不淘汰已落盘高危事件）；服务端 ACK 批量删除后统一同步目录；上报与本地暂存都失败时调用 `ReleaseHigh` 释放内存去重，WAL 保留并在下轮重新取出。记录 `wal_persist_failed_total` / `high_event_lost_total` 与 `wal_pending_max` / `wal_bytes` / `wal_oldest_wait_sec` 积压指标，以及 `wal_write_failed_total` / `wal_read_failed_total` / `wal_corrupted_total` / `wal_retry_total` / `wal_capacity_percent` / `wal_near_full`（容量 ≥80% 预警并进入健康原因，绝不删除已落盘高危证据）；重启时从 WAL 恢复未 ACK 事件并按 `event_id` 去重，服务端确认后清理。普通事件队列独立有界，拥堵只影响普通事件，不阻塞高危读取与持久化。
- **进程状态读取失败分类与连续失败计数**（`internal/behavior/procstate.go`）：区分 `gone`（正常退出/PID 复用）、`permission`（权限不足）、`read`（读取失败）、`parse`（解析失败）、`truncated`（超限）、`timeout`、`panic`；`FailReasons` / `FailKinds` / `FailStreaks` 显式记录原因、分类和连续失败轮数（成功或进程退出后清零）。进程退出或单次读取失败绝不生成空状态覆盖旧基线；权限不足/读取失败保留旧基线并跳过依赖规则 diff，不完整快照不参与判定。
- **audit 跨批组装可配置与统计**（`internal/behavior/audit.go`）：`pending ≤256`、`emitted ≤4096`、`TTL 30s`、单轮读取 1MB 均可通过 `config.yaml` 配置；启用 EOE 时等 EOE 到达才输出完整事件，轮转不清空 pending，超长行、缓存淘汰、超时不完整事件均计数并计入 `lost_events` / `health_reasons`，不静默丢弃。轮转旧文件支持多轮补读（`rotations` 游标持久化、连续轮转按 dev/ino 重定位、旧文件缺失/打开失败显式计入 `gap_events` 与丢失字节）。
- **spool 可靠落盘与容量保护**（`internal/agent/spool.go`）：写入结构化元数据（`event_id`、`severity`、`event_type`、`created_at`、`payload_hash`、`delivery_status`），恢复时按真实等级而非文件名判断优先级；临时文件写入 → `fsync` → 原子 `rename` → 目录 `fsync`，启动清理遗留 `.tmp` 并校验 `payload_hash`。总容量 100MB、单文件 256KB、普通事件 7 天，高危优先保留；**磁盘耗尽时高危事件也可能无法保存，此时通过 `spool_dropped_total` 与 `health_reasons` 显式告警，不声称绝对不丢失**。
- **业务影响监控与有效内存限制**（`internal/agent/resource.go`）：心跳新增用户态/系统态 CPU、procfs 读取字节/读取调用/readlink/maps/FD 遍历工作量、单轮最长耗时、扫描覆盖率与失败原因，以及宿主机 CPU/iowait、可用内存占比（MemAvailable/MemTotal，低于 10%/5% 触发压力/严重降级）、PSI CPU/IO avg10、cgroup CPU 限流、Agent 磁盘写入增量与 `monitor_overhead_ratio`（Agent CPU 占整机 CPU 容量比例）。**RSS 配置语义统一**：`max_memory_mb` / `max_memory_percent` / 可用内存 1/4 取最严格者为硬上限；`pressure_rss_mb` / `critical_rss_mb` 为压力/严重阈值并受硬上限约束（`pressure < critical` 保证逐级降级），启动时打印实际生效阈值，并打印 `max_proc_scan` / `max_proc_state_procs` / `max_workers` / `max_proc_scan_ms` / `proc_state_interval` / `maps_interval` / `fd_interval` 的实际生效值。`normal` 全量预算、`pressure` 缩小预算/深检进程数/并发并降低 maps/FD 频率、`critical` 暂停非必要深检但保留轻量监控与高危事件采集/持久化，并明确上报 `overloaded`。
- **新增配置**（`config.yaml`）：`max_memory_mb`、`max_memory_percent`、`max_proc_state_procs`、`max_proc_maps_bytes`、`max_proc_fds`、`max_workers`、`audit_max_pending`、`audit_max_emitted`、`audit_pending_ttl_sec`、`audit_max_bytes_per_poll`、`spool_max_bytes`、`spool_max_file_bytes`、`spool_max_age_days`。

### 第二轮任务书补齐（快照/深检分离、事件完整性、游标可靠性与批量持久化）

- **进程快照完整性与深检完整性分离**（`internal/behavior/procstate.go`）：`ProcScanResult` 新增 `SnapshotComplete`（/proc 枚举 + 轻量识别是否完整）与 `DeepScanComplete`（本轮枚举到的服务进程深检是否全部完成），`Complete = SnapshotComplete && DeepScanComplete` 保持兼容；新增 `Enumerated` 记录全部枚举到的服务进程 key。**只有 `SnapshotComplete=true` 才清理“枚举中已不存在”的历史进程基线**；已枚举但因预算/超时/失败未深检的服务进程保留旧基线，不误判为退出；枚举截断/读取失败时整体保留基线。
- **调度公平性修正**（`scheduleCandidates`）：先覆盖全部“从未深检”的新进程（高危保底名额 + 普通名额 + 其余新进程），再让历史高危服务插队（每轮受名额约束），最后是长期未检查的普通服务；修复历史高危进程每轮固定占用名额、反复深检同一批而拖慢新进程与轮转覆盖的问题（10000 进程/200 服务进程规模下 7 轮全部覆盖）。
- **audit 事件完整性标记**（`internal/model/behavior.go`、`audit.go`）：`ExecEvent` / `FileEvent` / `NetEvent` 与 `BehaviorEvent` 新增 `Completeness` 字段：`complete`（收到 EOE）/ `unverified`（日志未启用 EOE，无法确认）/ `expired`（等待 EOE 超时，按不完整证据输出并计入 `ExpiredPending`）。不完整事件不再伪装成完整事件；`CollectStatus` 新增 `audit_complete_ratio`、`audit_incomplete_events`、`audit_evicted_events` 并写入健康原因。
- **audit 游标持久化可靠性**（`audit.go`）：`saveCursor` 改为「临时文件 → fsync → 原子 rename → 父目录 fsync」并返回错误；`CommitUpTo(off) error` / `Commit() error` 先落盘成功才推进内存偏移，失败返回错误且不推进；`Poll` 初始游标落盘失败返回错误；`auditpump` 感知提交失败后计入 `audit_cursor_save_failed_total` 并写入采集健康原因（下轮重读、幂等去重）。
- **Agent 入侵节点可靠暂存**（`incident.go`、`agent.go`）：待确认入侵节点 ID 随 `incidents.json` 持久化（`pending` 字段，fsync + 原子 rename + 目录 fsync）；每轮把本轮新增/变化节点与上次未确认节点一起上报，**只有上报成功或成功写入本地 spool 才 ACK 清除**，都失败则保留待确认状态下轮重试，进程崩溃/重启后自动补发；ACK 只清标记不删除节点证据。
- **服务端入侵节点证据体积上限**（`internal/server/incident_sanitize.go`）：单次上报最多处理 100 个节点；单节点信号 ≤200、进程链 ≤16、网络 ≤50、文件 ≤100、证据 ≤100、状态历史 ≤100；标题 ≤512B、目标 ≤1024B、命令行/路径 ≤2048B、详情/建议/证据值 ≤4096B；单节点证据序列化总量 ≤64KB（超限优先保留最新信号与证据，从最旧裁剪）。所有裁剪保证 UTF-8 字符完整。
- **服务端入侵节点持久化批量化**（`internal/server/incident_store.go`）：`Apply` 改为脏标记 + 后台每 500ms 合并刷盘（同一主机多次上报合并为一次整文件写入），人工关闭（`Close`）同步落盘；`Flush()` / `Close()` 在测试与服务端优雅退出时兜底刷盘。
- **采集状态字段补充**：`ProcCoverage` 新增 `snapshot_complete`、`deep_scan_complete`、`deep_coverage`（深检覆盖率 = deep_scanned / service_processes，口径仍仅指服务进程深度检查）。
- **测试**：新增 `internal/behavior/taskbook_test.go`（游标提交失败与重试、超时事件完整性、快照/深检分离与基线清理、枚举截断保留基线、入侵节点 pending 持久化与 ACK）、`scale_taskbook_test.go`（10000 进程内存调度规模测试 + `SENTINEL_SCALE_TEST=1` 开启的 1000 进程真实文件系统测试）、`internal/server/incident_sanitize_test.go`（字段/体积裁剪、单次节点上限、批量刷盘与同步关闭）。

### 第三轮代码评审修复（PID 复用、WAL 权威队列、宿主机压力与配置生效）

- **Audit 高危游标安全与崩溃恢复**：`audit.go` 同时记录事件起始/结束绝对偏移（`EventStartOffsets()` / `EventOffsets()`），修复增量解析重复叠加 `baseOffset` 导致偏移翻倍；WAL 失败时游标退到失败事件起始偏移，新增崩溃恢复测试模拟“WAL 失败 → 进程退出 → 重启后从游标重读并重新采集”。
- **WAL 权威队列与分页补充**：`eventWAL` 改为目录索引 + 按需读取，`Pending(limit, skip)` 分页恢复，`Drain`/`pollOnce` 自动从 WAL 补充内存队列；启动恢复超过内存容量的事件不再滞留；新增 WAL 独立容量、组提交（`WriteBatch` 批量写文件后统一目录 fsync）、批量 ACK 同步目录与积压指标。
- **进程 PID 复用防护**：`readProcIdentityBrief` 不再在 `stat` 解析失败时回退为 `StartTime=0` 身份；深检前后各复验一次 `StartTime`，深检前发现变化、`status` 不存在或复验发现进程退出/PID 复用均返回 `Gone`，跳过状态更新、不覆盖旧基线、不产生身份变化告警。
- **max_proc_scan 真正生效**：`buildProcStateOptions` 将 `max_proc_scan` 映射到 `LightMaxProcs`，同时限制 `/proc` 轻量枚举数量与轻量预算条目数；与 `max_proc_scan_ms`（时间预算）、`max_proc_state_procs`（深检数量）、`max_workers`（并发）职责分离。
- **宿主机压力降级**：新增宿主机 CPU/iowait、PSI、cgroup 限流、Agent 磁盘写入与 `monitor_overhead_ratio` 指标，纳入 `pressure/critical` 判定；`pressure` 下 maps/FD 周期翻倍、并发减半；`critical` 仍保留 audit 高危采集与 WAL 持久化（有专项测试）。
- **RSS 阈值语义统一**：硬上限与压力/严重阈值分层并在启动日志打印实际生效值。
- **测试**：新增 `internal/agent/audit_reliability_test.go`、`internal/agent/resource_pressure_test.go`、`internal/behavior/procstate_identity_test.go`；全量 `go test ./...`、`go vet ./...`、Linux amd64/arm64 交叉编译通过。

### 传输安全（原生 HTTPS / mTLS / Token 轮换）

- **服务端 HTTPS**：`--tls-cert` / `--tls-key`（PEM，同时配置后 `ListenAndServeTLS`，最低 TLS 1.2）；`--client-ca` 配置后开启 **mTLS**（`RequireAndVerifyClientCert`，只信任该 CA 签发的 Agent 客户端证书）。
- **Agent HTTPS / mTLS**：`--tls-ca`（校验服务端证书的私有 CA，可与系统根证书并存）、`--tls-cert` + `--tls-key`（客户端证书，mTLS 用）、`--tls-insecure`（仅测试跳过校验，启动告警）。TLS 参数校验失败启动即报错（cert/key 必须成对）。
- **Token 轮换**：服务端 `--token` 支持逗号分隔多个 Token，`--token-file` 每行一个（`#` 注释），轮换期新旧并存、逐 Token 常量时间比较；Agent `--token-file` 每周期实时读取文件（优先于 `--token`），修改文件即可不重启轮换 Token；文件缺失/为空回退 `--token`。
- **示例**：
  ```bash
  # 服务端：HTTPS + mTLS + 双 Token（轮换期）
  sentinel server --listen :8443 --data /var/lib/sentinel \
    --tls-cert /etc/sentinel/server.pem --tls-key /etc/sentinel/server-key.pem \
    --client-ca /etc/sentinel/agent-ca.pem --token-file /etc/sentinel/tokens.txt
  # Agent：校验服务端 CA + 客户端证书 + 热轮换 Token 文件
  sentinel agent --server https://10.0.0.5:8443 --tls-ca /etc/sentinel/server-ca.pem \
    --tls-cert /etc/sentinel/agent.pem --tls-key /etc/sentinel/agent-key.pem \
    --token-file /etc/sentinel/agent.token
  ```
- 环境变量：`SENTINEL_TLS_CERT`、`SENTINEL_TLS_KEY`、`SENTINEL_CLIENT_CA`、`SENTINEL_TOKEN_FILE`（服务端）；`SENTINEL_TLS_CA`、`SENTINEL_TLS_CERT`、`SENTINEL_TLS_KEY`、`SENTINEL_TOKEN_FILE`（Agent）。

### maps 与 FD/fdinfo 独立周期调度

- **独立周期**：`ProcStateOptions` 新增 `MapsInterval` / `FDInterval`，Agent 对应 `--maps-interval` / `--fd-interval`（默认 0，表示跟随 `--proc-state-interval`/`--interval` 每轮深检都读取，兼容旧行为）。例如 `--maps-interval 10m --fd-interval 30m` 可在业务高峰单独降低 maps（内存马/异常模块）或 FD（写模式敏感文件）的读取频率。
- **按进程到期判断**：Watcher 为每个服务进程分别记录最近一次成功读取 maps 与 FD 的时间；每轮深检对每个候选进程只读取到期的部分，未到期部分沿用旧基线、不读取对应 procfs 文件、不跑对应规则 diff，也不计入 `Partial`/`Failed`。`status/exe/cwd` 身份检查仍按主深检周期执行，身份/权限变化（BEH-025）不受延后影响。
- **不误判与可观测**：maps 或 FD 延后时保留原有 `MappedFiles/AnonExec/OpenWrite` 与周期记录，不会把旧映射/FD 当作“消失”或在下轮重复告警；进程退出且枚举完整时同步清理基线与周期记录。`ProcScanResult` 新增 `MapsScanned`/`FDScanned`/`MapsDeferred`/`FDDeferred`，并透出到心跳 `proc_scan` 覆盖率字段，便于确认延后属于正常调度而非采集失败。
- **调用周期**：Agent 以 `min(--proc-state-interval, --maps-interval, --fd-interval)`（未配置项按 `--proc-state-interval` 或 `--interval`）调用监测器，确保更短的独立周期能及时执行；实际是否读取仍由每进程到期时间决定。

### 有界并发深检 worker 池

- **真实并发**：`ProcStateOptions.MaxWorkers`（Agent 由 `max_workers` 配置，默认 2，硬上限 8）控制单轮服务进程深检的并发度；`MaxWorkers=1` 时完全串行、不创建额外 goroutine，调用方线程本身作为 worker 参与执行。worker 仅在一轮扫描期间存在，扫描结束即退出，无常驻 goroutine。
- **不突破预算**：`ScanBudget.Allow()` 与 `MaxProcs` 名额在池锁内按串行语义领取（`inFlight` 预留名额），并发不会多扫、不会突破单轮时间/条目/进程数上限；每进程仍使用独立的“总截止时间 + 100ms 单进程上限”预算。失败任务释放名额后由其他候选补位，与串行覆盖语义一致。
- **模式自适应**：`ResourceManager.MaxWorkers()` 在 `normal` 使用配置值、`pressure`/`critical` 自动减半并至少保留 1；Agent 每轮通过 `SetMaxWorkers` 下发，与 `SetMaxProcs`、`ScanBudget` 一起随三态降级收敛。
- **并发安全与隔离**：procfs 读取仅使用无状态 `fsutil.Root` 与原子计数，容器归属解析为只读；单进程深检 panic 被 recover 转为失败原因，不会导致 Agent 退出。`ProcScanResult.Workers` 与心跳 `proc_scan.workers` 记录本轮实际并发度。
- **等价性验证**：单测对比 `MaxWorkers=1` 与 `MaxWorkers=4` 在完整轮、紧预算轮、恢复轮下的事件集合与覆盖计数完全一致；20 次重复运行无抖动。合成基准（Windows/i5-6300U/64 服务进程）：串行 81.4ms/op vs 4 worker 55.1ms/op（约 1.48×，磁盘型负载提升有限），内存分配基本持平（约 4.63MB/op）。

> 尚未实现：eBPF 采集、真实 Linux 生产业务压测（MySQL/Redis/Java/Nginx 业务指标对比）。

## 快速开始

### 1. 构建

```bash
go build -o bin/linux_Sentinel_Sec .     # 当前平台
make build-linux                          # 交叉编译 linux amd64 / arm64
# 或 Windows 下运行 build.bat
```

部署到 Linux 主机时把二进制改名或软链为 `sentinel`：

```bash
install -m 755 bin/linux_Sentinel_Sec_linux_amd64 /usr/local/bin/sentinel
```

### 2. 启动服务端

```bash
sentinel server --listen :8080 --data /var/lib/sentinel --token change-me
# 浏览器打开 http://<服务端IP>:8080/ 即为展示页面
```

### 3. 在物理机 / 虚拟机上启动 Agent（容器内无需安装）

```bash
# 物理机、虚拟机、数据库服务器（MySQL / TiDB 节点）统一安装一个 Agent；
# 宿主机上的容器由该 Agent 从外部自动发现并巡检（连接、特权、挂载、资源占用等）
sentinel agent --server http://10.0.0.5:8080 --token change-me --interval 5m

# 只想巡检主机自身、不碰容器
sentinel agent --server http://10.0.0.5:8080 --token change-me --no-container-scan

# 无 Docker socket 权限的环境：仅通过 /proc 发现容器与连接
sentinel agent --server http://10.0.0.5:8080 --token change-me --no-docker-api
```

参数 / 环境变量：

| 参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `--server` | `SENTINEL_SERVER` | `http://127.0.0.1:8080` | 服务端地址 |
| `--token` | `SENTINEL_TOKEN` | 空 | 上报鉴权 Token（服务端 `--token`） |
| `--token-file` | `SENTINEL_TOKEN_FILE` | 空 | 从文件读取 Token，每周期重读支持不重启轮换（优先于 `--token`） |
| `--tls-ca` | `SENTINEL_TLS_CA` | 空 | 校验服务端 HTTPS 证书的私有 CA（PEM） |
| `--tls-cert` / `--tls-key` | `SENTINEL_TLS_CERT` / `SENTINEL_TLS_KEY` | 空 | 客户端证书/私钥（服务端开启 mTLS 时使用，必须成对） |
| `--tls-insecure` | - | false | 跳过服务端证书校验（仅测试，启动告警） |
| `--id` | `SENTINEL_AGENT_ID` | 自动生成并持久化 | Agent 唯一 ID |
| `--root` | - | `/` | 扫描根目录；离线分析时可指向采集包 |
| `--interval` | - | `5m` | 采集上报周期（最小 10s） |
| `--once` | - | false | 采集上报一次后退出（适合 cron / 调试） |
| `--state-dir` | `SENTINEL_STATE_DIR` | `./sentinel-state` | 保存 agent_id、异常状态 `anomalies.json`、每日备份 `baseline/`、失败暂存 `spool/` |
| `--baseline-days` | - | 7 | 本地每日备份保留天数（0 关闭） |
| `--full-report` | - | false | 同时上报完整报告到旧接口 `/api/v1/agent/report`（调试用，默认关闭） |
| `--config` | - | `config.yaml` | 巡检项配置（近期天数、白名单等） |
| `--tags` | `SENTINEL_TAGS` | 空 | 自定义标签，逗号分隔，展示在主机卡片上 |
| `--no-docker-api` | - | false | 关闭 Docker Engine API 只读查询，仅用 `/proc` 发现容器 |
| `--no-container-scan` | - | false | 关闭宿主机容器发现，只巡检主机自身 |
| `--proc-watch` | - | true | 进程树实时监控（快照差分 + 父子链规则，仅异常事件上报；`--proc-watch=false` 关闭） |
| `--proc-watch-interval` | - | `10s` | 进程树快照间隔（最小 2s，负载高时自动退避到最大 60s） |
| `--proc-state` | - | true | 服务进程自身状态监测（maps/fd/status：异常模块、内存马、身份变化；`--proc-state=false` 关闭） |
| `--proc-state-interval` | - | 0 | 服务进程深检独立周期（默认跟随 `--interval`；可单独降频） |
| `--maps-interval` | - | 0 | 服务进程 maps 独立检查周期（默认跟随深检周期；如 `10m` 单独降频） |
| `--fd-interval` | - | 0 | 服务进程 FD/fdinfo 独立检查周期（默认跟随深检周期；如 `30m` 单独降频） |
| `--audit` | - | true | 启用 auditd 事件采集（execve/文件/connect；日志不可用时自动降级） |
| `--audit-log` | `SENTINEL_AUDIT_LOG` | 取 `config.yaml` | auditd 日志路径（缺省 `/var/log/audit/audit.log`） |
| `--perf` | - | true | 资源预算与三态自适应降级（normal/pressure/critical，压力下暂停非关键深检） |
| `--verbose` / `--no-color` | - | false | 本地同时打印完整巡检报告 |

> Agent 运行在 Linux 上，建议 root（读取 `/etc/shadow`、`/proc/*/environ`、容器进程网络命名空间）；权限不足的检查项会自动跳过并在报告里标注。

### 4. 本机演示（无需真实主机）

```bash
go run ./tools/genfixture -preset all -out ./testdata/fixtures   # 生成 host / db / container 三套模拟主机
go build -o bin/linux_Sentinel_Sec .

# 终端 A
./bin/linux_Sentinel_Sec server --listen 127.0.0.1:18080 --data ./testdata/server-data --token demo-token

# 终端 B（三个 Agent 分别上报）
./bin/linux_Sentinel_Sec agent --server http://127.0.0.1:18080 --token demo-token --once --id web-prod-01 \
  --root ./testdata/fixtures/host --state-dir ./testdata/agent-state/web-prod-01 --tags role=web,env=prod
./bin/linux_Sentinel_Sec agent --server http://127.0.0.1:18080 --token demo-token --once --id tidb-prod-01 \
  --root ./testdata/fixtures/db --state-dir ./testdata/agent-state/tidb-prod-01 --tags role=tidb,env=prod
./bin/linux_Sentinel_Sec agent --server http://127.0.0.1:18080 --token demo-token --once --id app-vm-01 \
  --root ./testdata/fixtures/container --state-dir ./testdata/agent-state/app-vm-01 --tags role=k8s-node,env=prod
# 打开 http://127.0.0.1:18080/ 查看
```

`--once` 模式下同样会：生成 `anomalies.json`、写当天 `baseline/2026-12-23.json`、发心跳、上报异常（同一台主机重复执行 `--once`，相同异常不会重复上报）。演示预期：`web-prod-01` 首轮 open 26 条（活动异常 26）、`app-vm-01` open 5 条、`tidb-prod-01` 0 条仅心跳；页面 KPI 显示纳管 3 / 活动异常 31 / 疑似被控制 2 / 已恢复 0。要观察 `resolve` 语义，可在多轮 `--interval` 运行中修复某个问题，连续 3 轮未再命中后自动上报恢复。

演示数据覆盖三种典型形态：

| 主机 | 运行环境 | 识别角色 | 演示结果 |
|---|---|---|---|
| `web-prod-01` | 物理机 | - | 失陷样本：后门 UID 0、空口令、cron 下载执行、ld.so.preload、反弹 Shell、挖矿进程、爆破后登录成功 → 评分 0 / E |
| `tidb-prod-01` | 虚拟机 (KVM) | MySQL、TiDB、TiKV、PD | 基线较干净：仅提示 4000/2379 对外监听等暴露面 → 评分 86 / B，不误报数据库进程 |
| `app-vm-01` | 虚拟机 (KVM)，Agent 装在虚机上 | Docker、Nginx | 外部发现 2 个容器：`checkout-api`（特权、挂 docker.sock、宿主机目录 rw、明文口令、bash→203.0.113.9:4444 外联）与 `nginx`（普通 Docker 容器，80 监听 + 到 MySQL 3306 的正常连接）→ 评分 0 / E |

宿主机侧容器发现的具体能力（均无需容器内安装 Agent）：

- **容器清单**：ID、名称、运行时（docker / containerd / cri-o / podman / K8s Pod）、镜像（Docker API 可用时）、PID、启动时间、运行状态
- **连接情况**：每个容器的监听端口、ESTABLISHED / SYN_SENT 外联（本地地址、远端 IP:端口、所属进程），支持识别反弹 Shell（bash/nc 等持有外联）与矿池/后门端口外联；数据库类业务端口（3306/6379 等）不误报
- **安全面**：特权容器（CapEff 全量）、docker.sock / containerd.sock、宿主机块设备与敏感目录挂载（rw/ro）、host 网络 / host PID / host IPC、敏感环境变量名（值不采集）、root 运行
- **资源占用**：cgroup v2 内存用量/上限、CPU 累计时间

## 巡检项

| 检查项 | 前缀 | 内容 |
|---|---|---|
| `account` | ACC | UID 0 后门账号、空口令、弱哈希（DES/MD5/SHA1）、口令策略（login.defs）、sudoers（NOPASSWD / 权限 / 可逃逸命令） |
| `ssh` | SSH | sshd_config（root 登录、口令认证、空口令、转发、MaxAuthTries 等，缺失项按 OpenSSH 默认值评估）、authorized_keys 权限 / 近期变更 / 可疑 `command=` |
| `persistence` | PER | cron、systemd `.service` Exec 行、rc.local / profile 脚本、`/etc/ld.so.preload`、PAM `pam_exec` |
| `process` | PROC | 已删除 exe、可写目录执行、已知挖矿进程名、反弹 Shell 命令行、LD_PRELOAD 注入、监听端口与端口→进程映射 |
| `behavior` | BEH | 进程树父子链：Web/数据库服务进程派生 Shell、下载/网络工具、解释器内联代码（静态检查）；Agent 运行时另做 10s 快照差分，捕获新进程的反弹 Shell/下载执行/挖矿命令行、可写目录执行、已删除 exe |
| `file` | FILE | SUID/SGID、/etc 全局可写、临时目录 sticky 位与隐藏目录、近期变更文件、临时目录可疑可执行/脚本 |
| `log` | LOG | 认证日志（失败爆破、爆破后登录成功、未知账号登录、root 口令登录）、wtmp 二进制登录记录解析 |
| `kernel` | KRN | Rootkit 内核模块、模块与 /sys/module 不一致、ASLR/kptr_restrict/rp_filter/dmesg_restrict、PID 1 校验 |
| `container` | CON | **宿主机侧**：发现本机容器（/proc cgroup + 只读 Docker API），检查特权容器、docker.sock、宿主机块设备/敏感路径挂载、host 网络/PID/IPC、敏感环境变量（仅名称）、root 运行、容器网络连接（监听/外联/反弹 Shell/可疑端口）与资源占用；Agent 被装进容器时自动切换为容器内自检 |
| `service` | SVC | 服务角色识别（MySQL/MariaDB/TiDB/TiKV/PD/TiFlash/PostgreSQL/MongoDB/Redis/ClickHouse/Elasticsearch/Web/消息队列/容器运行时）、数据库进程 root 运行、数据库端口对外暴露 |

每条发现包含：编号、等级（critical/high/medium/low/info）、标题、目标、证据、修复建议、MITRE ATT&CK 编号。评分：满分 100，critical −25、high −10、medium −4、low −1。

### 行为事件规则（进程树 / 新进程差分）

| 规则 | 等级 | 触发条件 | ATT&CK |
|---|---|---|---|
| BEH-001 | Web 父进程 Critical / 数据库父进程 High | `nginx / php-fpm / apache / node / java / tomcat / gunicorn / uwsgi …` 或 `mysqld / postgres / redis / tidb-server / tikv-server …` 派生 `sh / bash / dash / zsh / busybox …` | T1059.004 |
| BEH-002 | High | Web/数据库服务进程派生 `curl / wget / nc / ncat / socat / ssh / scp …` | T1105 |
| BEH-003 | High | Web/数据库服务进程派生 `python / perl / ruby / php / lua` 并带 `-c / -e / -r / --eval` 内联代码 | T1059 |
| BEH-004 | High | 新进程从 `/tmp`、`/var/tmp`、`/dev/shm`、`/run`、`/dev` 等可写目录执行 | T1036 |
| BEH-005 | High | 新进程可执行文件已被删除（无文件落地 / 内存马常见特征） | T1070.004 |
| BEH-006 | Critical / High | 新进程命令行命中反弹 Shell、curl/wget 管道执行、Base64 解码执行、挖矿、写计划任务/SSH 公钥、清历史等特征 | T1059.004 / T1059 |

事件结构包含时间、规则、等级、目标、详情、建议与**进程链**（从根进程到事件进程的 `pid/comm/cmdline/exe/uid`），critical/high 事件进入异常状态机（指纹去重、`open` 一次、连续 3 轮消失 `resolve`），经 `/api/v1/agent/anomaly` 上报，展示在 Web 页面活动异常面板与主机详情抽屉。

## 服务端 API

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/v1/agent/heartbeat` | Agent 心跳（需 `Authorization: Bearer <token>`），更新主机在线状态、评分、活动异常数 |
| POST | `/api/v1/agent/anomaly` | Agent 上报异常事件（`open` / `resolve`），按 `event_id` 幂等去重 |
| POST | `/api/v1/agent/incident` | Agent 上报入侵节点增量（新建/追加信号/状态变化），按 `incident_id` 幂等、按 `event_id` 去重信号 |
| GET | `/api/v1/incidents?agent=&state=&severity=&q=` | 跨主机检索入侵节点（open/ongoing/quiet/unknown/closed） |
| GET | `/api/v1/incidents/{id}?agent=` | 单个入侵节点完整时间线（信号、进程链、文件/网络、证据、状态历史） |
| POST | `/api/v1/incidents/{id}/close?agent=` | 人工关闭入侵节点（记录操作人/原因/时间，不删除证据；新行为出现时可重新打开） |
| POST | `/api/v1/agent/report` | 旧接口：完整报告上报（`--full-report` 调试用，仍保留兼容） |
| GET | `/api/v1/overview` | 异常总览：主机数、在线/离线、疑似被控制、活动/已恢复异常、严重度分布、主机列表、活动异常 Top（≤300） |
| GET | `/api/v1/anomalies?status=&severity=&agent=&q=&limit=` | 跨主机检索异常记录（status=active/resolved，q 匹配标题/主机/目标/详情） |
| GET | `/api/v1/agents` | 主机列表（含状态、评分、活动异常数、被控制原因） |
| GET | `/api/v1/agents/{id}` | 主机画像 + 该主机异常记录（活动 + 已恢复） |
| GET | `/api/v1/agents/{id}/reports` | 历史完整报告索引（旧接口保留） |
| GET | `/api/v1/reports/{reportID}?agent={id}` | 单份完整报告（旧接口保留） |
| GET | `/api/v1/findings?severity=&check=&agent=&q=&limit=` | 跨主机检索发现项（基于旧存储的最新完整报告） |
| GET | `/healthz` | 健康检查 |
| GET | `/` | 展示页面（内嵌） |

服务端参数：`--listen :8080`、`--data ./data`、`--token`（逗号分隔多 Token，为空且无 `--token-file` 不鉴权）、`--token-file`（每行一个 Token）、`--tls-cert` / `--tls-key`（HTTPS）、`--client-ca`（mTLS 客户端证书校验）、`--max-reports 50`（每主机保留历史完整报告份数）、`--online-window 15m`（心跳超时判离线）。

存储为纯文件，便于备份/迁移：

- 新模型（异常优先）：`data/hosts/<agent>.json`（主机最新状态）、`data/anomalies/<agent>.json`（异常记录，每台 ≤200 条 + 最近 300 个已处理事件 ID）
- 旧模型（完整报告，可选）：`data/agents.json`、`data/index.json`、`data/reports/<agentID>/<reportID>.json`
- Agent 本地：`<state-dir>/agent_id`、`anomalies.json`、`baseline/YYYY-MM-DD.json`、`spool/`

## 生产部署

- systemd：`deploy/sentinel-server.service`、`deploy/sentinel-agent.service`
- Docker / Compose：`deploy/Dockerfile`、`deploy/docker-compose.yml`（只部署服务端；Agent 直接装在物理机/虚拟机上，不进入业务容器）
- **上报安全**：支持原生 HTTPS（`--tls-cert/--tls-key`）、mTLS（`--client-ca` + Agent `--tls-ca/--tls-cert/--tls-key`）与多 Token/Token 文件热轮换（`--token` 逗号分隔、`--token-file`）；上报内容包含命令行、进程链、内网地址与证据，跨不可信网络必须启用 HTTPS，仍建议内网专线/最小暴露面部署。

## 单机 CLI 模式（不依赖服务端）

```bash
sentinel scan                                  # 或直接 sentinel（兼容旧用法）
sentinel scan --json r.json --md r.md
sentinel scan --root /data/collect --only account,ssh,persistence
sentinel --list-checks
```

常用参数：`--root`、`--config`、`--json`、`--md`、`--out-dir`、`--only` / `--skip`、`--min-severity`、`--recent-days`、`--no-color`、`--verbose`。退出码：`0` 无高危及以上；`3` 存在高危/严重；`1` 运行错误；`2` 参数错误。

## 配置（config.yaml）

精简 YAML 子集：`recent_days`、`log_days`、`max_file_size`、`max_findings_per_check`、`suid_dirs`、`recent_dirs`、`auth_log_files`、`suspicious_ports`、`whitelist_ips`、`whitelist_users`、`exclude_paths`、`enabled_checks`、`disabled_checks`。Agent 与服务端共用同一份巡检配置。

性能与行为监测相关配置（均可省略，使用默认值）：

- 性能保护：`performance_enabled`、`max_proc_scan_ms`、`max_proc_scan`、`pressure_rss_mb`、`critical_rss_mb`、`max_spool_per_round`、`max_memory_mb`、`max_memory_percent`。
- 服务进程深检：`max_proc_state_procs`（默认 64）、`max_proc_maps_bytes`（默认 1MB）、`max_proc_fds`（默认 512）、`max_workers`（并发深检 worker，1~8，默认 2）。
- audit 组装/读取：`audit_max_pending`、`audit_max_emitted`、`audit_pending_ttl_sec`、`audit_max_bytes_per_poll`。
- 本地 spool 容量：`spool_max_bytes`、`spool_max_file_bytes`、`spool_max_age_days`。
- 行为监测：`behavior` 段的 `audit_log`、`audit_enabled`、`proc_state_enabled`、`dedup_window_min`、`quiet_after_min`、`incident_window_sec`、`max_events_per_container_per_min`。

## 目录结构

```
linux_Sentinel_Sec/
├── main.go                     子命令分发: agent / server / scan
├── cmd/root.go                 单机 scan 模式
├── config.yaml                 巡检配置
├── docs/intrusion-behavior-plan.md  入侵行为检测与入侵节点定位方案（v1.1）
├── internal/
│   ├── agent/                  Agent: 周期采集、异常状态机/去重、每日备份、心跳与异常上报、失败暂存补发、资源三态降级、WAL/spool、TLS
│   ├── server/                 服务端: HTTP API、异常/入侵节点存储（hosts/anomalies/incidents）、旧报告存储、保留策略、Token/mTLS
│   ├── web/                    内嵌展示页面 (index.html，异常优先视图)
│   ├── sysinfo/                系统画像、运行时判定（容器/虚机/物理机）、服务角色识别
│   ├── containers/             宿主机侧容器发现：cgroup 归组、连接/挂载/环境/资源、只读 Docker API
│   ├── behavior/               进程树快照/差分引擎、父子链规则、auditd 事件解析与组装、服务进程 maps/fd 深检（有界 worker 池）、入侵节点状态机
│   ├── checks/                 10 类巡检项 + 可疑特征库
│   ├── model/                  数据结构（Finding / Report / AnomalyEvent / Heartbeat / HostState / Overview / BehaviorEvent / IntrusionNode）
│   ├── fsutil/                 逻辑根目录（真实根 / 容器根 / 离线根）与限量读取
│   ├── config/                 配置加载
│   ├── scan/                   巡检调度与评分
│   └── report/                 终端 / JSON / Markdown 输出
├── tools/genfixture/           模拟主机生成器（host / db / container）
├── deploy/                     systemd 单元、Dockerfile、docker-compose
└── testdata/                   演示数据与截图
```

## 测试

```bash
go test ./...     # checks / fsutil / scan / agent / server / sysinfo
go vet ./...
```

## 边界说明

- 工具只做只读采集与判定，不修改被检文件；数据库服务器、TiDB 节点上的数据库进程与端口按正常业务识别，不做专项数据库审计。
- 离线 `--root` 模式（含 Windows 分析机）下，权限位类判定（SUID、全局可写、sticky、可执行位）与 `/proc/<pid>/fd` 符号链接不可用，会自动跳过并在检查项说明中标注；完整结果请在 Linux 上以 root 运行。
- 结论需结合业务基线与人工复核；`whitelist_ips` / `whitelist_users` / `exclude_paths` 用于压降误报。
