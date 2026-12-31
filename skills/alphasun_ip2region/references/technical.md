# alphasun_ip2region 技术参考

> 本文件供技能执行时作为补充上下文读取。技能入口见 `SKILL.md`。
> 目录遵循通用技能规范：`{skill-name}/` 根目录 + `scripts/`、`references/` 一层子目录，**所有文件深度 ≤ 2**（兼容 WorkBuddy、Claude Code 等宿主）。

## 一、依赖边界

| 依赖类型 | 状态 |
| --- | --- |
| 网络（IP 查询、地区反查与 IP 运算路径） | **无**。`scripts/ip_query.py`、`scripts/threat_store.py`、`scripts/region_reverse.py` 与 `scripts/ip_calc.py` 不导入任何网络模块，只读本地 xdb、SQLite 威胁库或标准库 `ipaddress` 计算 |
| 网络（域名解析） | **离线优先、按需联网**：先查可选 `data/hosts.txt`（零网络），未命中才由 `scripts/dns_resolve.py` 调用系统 `socket.getaddrinfo`；`--no-dns` 可禁用联网 DNS，断网自动降级 |
| 网络（归属地更新） | 仅 `raw.githubusercontent.com`；**仅 ETag 变化时才下载**，平时两次 HEAD |
| 网络（威胁更新） | 6 个公开免费情报源（见 §4.4）；逐源 ETag + 新鲜度检测，过期源自动剔除 |
| pip / 第三方包 | **无**。官方 Python binding 已平铺为 `scripts/ip2region_util.py` 与 `scripts/ip2region_searcher.py`；威胁库用标准库 `sqlite3`；DNS 解析用标准库 `socket` |
| 工作区外路径 / 外部引擎 | **无**。脚本以 `Path(__file__).resolve().parent.parent` 定位技能根，已实测任意 cwd 可调用 |
| 运行时 | 仅 Python 3.9+ 标准库（实测 3.13.14） |
| 定时调度 | 外部调度方可选（如宿主自动化或系统计划任务：归属地周检 + 威胁库每日）；停用后查询与手动更新不受影响 |
| 进程派生 / 动态执行 | **无**。全部脚本零 `subprocess`/`os.system`/`eval`/`exec`；自检在进程内完成（切换 cwd + 重定向 stdout），不派生任何子进程 |
| 文件写入 | 仅两类：更新器写技能内 `data/`；`region_reverse.py --export` 写用户显式指定路径（CSV/Markdown 清单） |

> 「不依赖网络」指 IP 字面量查询路径与本地 hosts 映射解析。数据首次获取、版本更新及未命中本地映射的域名解析需要联网；一旦 IP 库落盘，断网、内网隔离、无包管理权限均可正常查询 IP，域名走本地 hosts 或安全降级。
> 上游开源 xdb 由官方**不定期更新**（非按月发布），因此周检本质是 ETag 比对。

## 二、目录结构（两层）

```
alphasun_ip2region/
├── SKILL.md                          技能定义（官方 8 个必填字段 + 指令正文）
├── scripts/                          可执行脚本（官方 scripts/ 约定）
│   ├── ip_query.py                   归属 + 疑似威胁查询 CLI（IP 零网络）
│   ├── threat_store.py               本地威胁库只读引擎（零网络）
│   ├── dns_resolve.py                DNS 解析（本地 hosts 优先 + 系统解析器）
│   ├── region_reverse.py             按地区反查 IP 段引擎（零网络）
│   ├── ip_calc.py                    IP 地址确定性计算引擎（零网络）
│   ├── update.py                     归属地 xdb 更新器（周检联网点）
│   ├── threat_update.py              威胁情报多源更新器（每日联网点）
│   ├── selftest.py                   六层自检
│   ├── pack.py                       安装包构建与校验
│   ├── ip2region_util.py             官方 binding · util（原样，未改逻辑）
│   └── ip2region_searcher.py         官方 binding · searcher（仅改 1 行导入路径）
├── references/                       参考资料（官方 references/ 约定）
│   └── technical.md                  本文件
└── data/                             离线数据与运行时产物（文件均平铺）
    ├── ip2region_v4.xdb              IPv4 库 11.1 MB
    ├── ip2region_v6.xdb              IPv6 库 37.3 MB
    ├── version.json                  归属地库 ETag / SHA256 / 大小 / 获取时间
    ├── threat_ips.db                 威胁库（SQLite，精确 IP + CIDR 区间）
    ├── threat_version.json           威胁库来源 ETag / SHA256 / 计数
    ├── custom_scam_ips.txt           可选：本地电诈/钓鱼/自定义 IP 清单
    └── hosts.txt                     可选：本地域名→IP 静态映射（离线优先，兼容 /etc/hosts 格式）
```

**运行时产物也是平铺的，不产生第三层目录**：`data/update.log`、`data/threat_update.log`、`data/*.xdb.bak`（保留最近 5 份）、`data/threat_ips.*.db.bak`（保留最近 3 份）、`data/.update.lock`、`data/.threat_update.lock`、`data/*.part`。
所有脚本均设置 `sys.dont_write_bytecode = True`，运行不生成 `__pycache__`。

## 三、查询命令

以下命令均以**技能根目录**为当前工作目录；也可用绝对路径 `python <SKILL_DIR>/scripts/ip_query.py ...`。

```bash
python scripts/ip_query.py 1.2.3.4
python scripts/ip_query.py 1.2.3.4 240e:3b7:3272:d8d0:db09:c067:8d59:539e
python scripts/ip_query.py 163.com www.163.com       # 域名先解析为 IP，再查本地库
python scripts/ip_query.py 163.com --no-dns          # 禁用联网 DNS，仅用本地 hosts
python scripts/ip_query.py 163.com --dns-timeout 2   # 缩短 DNS 超时（默认 3 秒）
python scripts/ip_query.py --file ips.txt --json     # 每行一个 IP 或域名，支持 # 注释
cat ips.txt | python scripts/ip_query.py --stdin
python scripts/ip_query.py --region 中国/广东省/湛江市 --json   # 按地区反查 IP 段
python scripts/ip_query.py --region 中国|广东省|湛江市 --export city_ips.csv
python scripts/region_reverse.py --region 湛江市 --limit 10     # 独立反查 CLI
python scripts/ip_calc.py subnet 192.168.1.10/26 --binary
python scripts/ip_calc.py split 192.168.1.0/24 --subnets 4
python scripts/ip_calc.py vlsm 192.168.10.0/24 --requirements A:50,B:20,C:10
python scripts/ip_query.py --info                    # 归属地库 + 威胁库状态，不联网
python scripts/selftest.py                           # 六层自检（44 项）
```

### 返回字段

官方 region 原始格式 `国家|省份|城市|ISP|国家代码`，`0` 与空段归一为空字符串。威胁字段为**附加字段**，向后兼容原有消费方。

| 字段 | 含义 | 示例 |
| --- | --- | --- |
| `region` | 上游原始串，不改写 | `Australia\|Queensland\|Brisbane\|0\|AU` |
| `country` / `province` / `city` | 国家 / 省份 / 城市 | `Australia` / `Queensland` / `Brisbane` |
| `isp` | 运营商或机构 | 空（上游为 `0`） |
| `country_code` | 国家代码 | `AU` |
| `found` | 归属是否命中 | `true` |
| `threat_hit` / `threat_suspected` | 是否命中本地威胁库 | `true` |
| `threat_suspected_label` | 「疑似」+ 中文威胁类别 | `疑似攻击源 / 多源黑名单命中地址` |
| `threat_categories` | 类别代码列表 | `["attack", "aggregated"]` |
| `threat_sources` / `threat_source_count` | 命中来源 ID / 数量 | `["blocklist_de", "ipsum"]` / `2` |
| `threat_score` | 多源命中强度（40–100，非权威评分） | `60` |
| `threat_note` | 中文「疑似」说明 + 来源 + 免责声明 | 见下方示例 |
| `threat_last_seen` | 上游声明的数据日期（如有） | `2026-12-28` |
| `threat_db_updated_at` | 威胁库生成时间 | `2026-12-28T09:40:00+08:00` |

- **未命中归属**：`region=""`、`found=false`，**不是错误**（例如 `::`）。
- **未命中威胁库**：`threat_hit=false`、`threat_suspected=false`、`threat_note=""`；威胁库缺失或损坏时同样安全降级，不影响归属查询。
- **非法 IP**：`error="invalid_ip"`，退出码 1。
- **精度边界**：归属地为城市/ISP 粒度，不含 ASN、经纬度；威胁说明为公开情报聚合研判，**非最终定性**，禁止直接作为封禁或归责依据。

### DNS 解析字段与降级（顶层 `dns_used` / `dns_queries`）

域名输入先解析为 IP，再对每个 IP 执行归属地与威胁查询。单条域名结果可能展开为多条 IP 记录（A/AAAA 全量）。

| 字段 | 含义 | 示例 |
| --- | --- | --- |
| `offline` | 本次查询是否未发起联网 DNS 请求 | `true` / `false` |
| `dns_used` | 本次是否触发联网 DNS 请求（含尝试失败） | `false` |
| `dns_queries[].status` | `resolved` / `dns_error` / `dns_disabled` | `resolved` |
| `dns_queries[].method` | `local_hosts` / `system_getaddrinfo` / `none` | `local_hosts` |
| `dns_queries[].offline` | 该次解析是否零网络 | `true` |
| `dns_queries[].network_error` | 是否为网络层故障（触发后续短路降级） | `false` |
| `results[].input` / `input_type` | 原始输入与类型（`ip` / `domain`） | `163.com` / `domain` |
| `results[].resolved_ips` | 该域名解析出的全部 IP（IPv4 优先） | `["59.111.160.244"]` |
| `results[].dns_status` / `dns_offline` / `dns_elapsed_ms` | 解析状态 / 是否离线 / 耗时 | `resolved` / `true` / `0.1` |

**离线优先与降级顺序**：

1. `data/hosts.txt` 静态映射命中 → `method=local_hosts`、`offline=true`，零网络；文件缺省不存在。
2. 未命中且 `--no-dns` → `status=dns_disabled`，不发起网络请求。
3. 未命中且允许联网 → `socket.getaddrinfo`（默认 3 秒超时，IPv4/IPv6 双栈）；NXDOMAIN / 超时 / 无网络均返回结构化 `dns_error`，同批其他输入继续处理。
4. 网络层故障一旦确认（`network_error=true`），后续域名直接短路降级为「已跳过后续 DNS 请求」，避免批量等待超时。

### 按地区反查 IP 段（`mode="region_reverse"`）

`ip_query.py --region` 与独立脚本 `region_reverse.py` 共用同一引擎：将 xdb 载入内存后遍历分段索引，按 `国家|省份|城市|ISP` 过滤，逐段以「下一段起始 IP − 1」计算结束 IP。全程零网络、只读、不写 `data/`。

| 参数 | 含义 |
| --- | --- |
| `--region` | 地区条件，支持 `|` / `/` / 空格分隔的 1–4 级（国家、省份、城市、运营商）；单关键词在任意字段精确匹配 |
| `--ip-version` | `all` / `IPv4` / `IPv6`，默认 `all` |
| `--isp` | 附加运营商精确过滤 |
| `--merge` | 合并相邻且 `region` 一致的 IP 段 |
| `--limit` | 文本表格展示条数上限，默认 20，0 表示全部（JSON 始终返回全量） |
| `--export` | 导出完整清单到 `.csv`（UTF-8 BOM）或 `.md` |

| JSON 字段 | 含义 |
| --- | --- |
| `mode` / `offline` | 固定 `region_reverse` / `true` |
| `query` / `filter` / `isp_filter` / `merged` | 原始条件 / 归一化条件 / 运营商过滤 / 是否合并 |
| `count` / `by_version` / `elapsed_ms` | 命中段总数 / 分版本段数 / 扫描耗时 |
| `results[].start_ip` / `end_ip` / `address_count` | 段起止 IP / 区间逻辑地址数（IPv6 仅作区间长度，不代表实际分配） |
| `results[].country` / `province` / `city` / `isp` / `country_code` / `region` | 归一化归属字段与上游原始串 |

口径：xdb 按 IP 段存储，地区反查返回的是**归属段清单**而非逐地址枚举；上游城市/ISP 粒度不含 ASN 或精确物理位置。

### IP 运算引擎（`scripts/ip_calc.py`）

自然语言意图由 `SKILL.md` 编排层提取参数后调用本引擎；**禁止心算或直接凭记忆给出计算结果**。引擎仅用 Python 标准库 `ipaddress`，零网络、零第三方依赖、不读写数据文件，结果确定可复现。

| 子命令 | 覆盖能力 | 关键参数 |
| --- | --- | --- |
| `info` | 32/128 位结构、二进制与整数、A/B/C/D/E 分类与默认掩码、公有/私有（RFC 1918）、组播/回环/链路本地/保留/受限广播 | `<IP>` |
| `subnet` | 四大基础计算：网络地址（IP AND 掩码）、广播地址（主机位全置 1）、可用范围（网络+1 至 广播−1）、主机数 `2^主机位 − 2`；`--binary` 展示完整按位与与广播推导 | `<IP/前缀或IP>`、`--mask`、`--prefix`、`--binary` |
| `split` | 借位划分子网：子网数 `2^借位`、每子网主机数 `2^剩余主机位 − 2` | `--new-prefix` / `--subnets` / `--hosts-per-subnet`（三选一）、`--limit` |
| `same` | 两 IP 分别与掩码按位与，比较网络地址；相同→交换机二层通信，不同→路由器转发；附二进制过程 | `<IP1> <IP2> <掩码或前缀>` |
| `supernet` | 超网合并（路由聚合），基于 `collapse_addresses` 输出聚合 CIDR、节省条目数与路由压缩比 | `<CIDR1> <CIDR2> ...` |
| `vlsm` | 可变长子网掩码按多组主机需求降序分配最小合适前缀，输出地址利用率与剩余空间 | `--requirements A:50,B:20,C:10` |
| `convert` | 点分十进制 / 二进制 / 整数 / 十六进制互转 | `<IP>` 或 `--integer N --version 4\|6` |

**口径与容错降级**：

- CIDR 斜线记法取代传统 A/B/C 分类，`info` 仍给出传统类别与默认掩码供对照；VLSM 允许同一父网内不同子网使用不同前缀。
- 特殊地址：`0.0.0.0` 代表所有网段/未指定，`255.255.255.255` 为受限广播；主机位全 0 为网络地址、全 1 为广播地址。
- `/31`（RFC 3021 点对点，两端可用）与 `/32`（单机主机路由）按特殊口径处理并附说明；IPv6 无广播地址，不适用 `−2`，可用地址数按 `2^主机位` 计。
- 非法 IP、非连续掩码、非 2 的幂子网数、VLSM 空间不足、IPv4/IPv6 混用均返回结构化中文 `error` 与退出码 `2`；`--json` 在子命令前后均可使用。
- 计算引擎不依赖 xdb 或威胁库，库缺失/损坏/更新失败不影响 IP 运算。

### 数据库统计（顶层 `database_stats`）

查询结果在 `results` 之后附带 `database_stats`，文本输出末尾同步展示分版本统计块；读取仅涉及 xdb 头部与 SQLite 分组计数，零联网。

| 路径 | 含义 | 口径 |
| --- | --- | --- |
| `geo_database.IPv4 / IPv6.segment_count` | 归属地库 IP 段条目数 | `(endIndexPtr - startIndexPtr) / index_size`，即 xdb 分段索引记录数 |
| `geo_database.IPv4 / IPv6.updated_at` | 归属地库更新时间 | `data/version.json` 中该版本的 `fetched_at` |
| `geo_database.total.segment_count` | 归属地库合计条目数 | IPv4 + IPv6 |
| `threat_database.IPv4 / IPv6.ip_count` | 威胁库精确 IP 条目数 | `threat_ips` 按 `ip_version` 分组计数 |
| `threat_database.IPv4 / IPv6.range_count` | 威胁库 CIDR 区间条目数 | `threat_ranges` 按 `ip_version` 分组计数 |
| `threat_database.IPv4 / IPv6.total_entries` | 威胁库分版本条目总数 | `ip_count + range_count` |
| `threat_database.IPv4 / IPv6.updated_at` | 威胁库更新时间 | `meta.updated_at`（IPv4/IPv6 同批构建，时间一致） |

### 退出码

| 码 | 含义 |
| --- | --- |
| `0` | 全部查询正常（含未命中） |
| `1` | 存在非法 IP / 域名解析失败（`dns_error` / `dns_disabled`）/ 查询失败，或 `--info` 发现归属地库缺失、校验失败 |
| `2` | 参数或输入文件错误（含 `--region` 条件非法、导出格式不支持） |

## 四、定期更新

### 4.1 归属地库机制（周检）

```
HEAD 取 ETag ──► 与 version.json 比对 + 本地 SHA256 复核
                    ├─ 一致 ─► 跳过（零下载、零写盘）
                    └─ 变化 ─► 下载到 .part
                                 ├─ 长度 / SHA256 / xdb 头部 IP 版本校验
                                 ├─ 基准 IP 试查（v4 3 个、v6 2 个）
                                 ├─ 备份旧库到 data/*.xdb.bak
                                 └─ os.replace 原子替换 + 更新 version.json + 追加日志
```

任一环节失败：删 `.part`、**保留原库**、记 ERROR、退出码 1，离线查询不受影响。
网络重试固定 2 次并带超时（HEAD 20 s / GET 180 s），更新锁含 30 分钟陈旧回收，无无限循环或死锁。

### 4.2 归属地库命令

```bash
python scripts/update.py --check       # 只比对 ETag，不下载、不写盘
python scripts/update.py               # 有变化才更新
python scripts/update.py --json        # 结构化报告，自动化实际使用
python scripts/update.py --force       # 忽略 ETag 强制重新拉取
python scripts/update.py --baseline    # 迁移/重装后重建版本基线
python scripts/update.py --rollback    # 从最近 .xdb.bak 回滚
```

回滚后 ETag 置空，**下一次自动更新会重新拉取官方最新版**；若要长期固定旧版需停用自动化。

### 4.3 定时自动化

| 属性 | 归属地库 | 威胁库 |
| --- | --- | --- |
| 名称 | `alphasun_ip2region 离线 IP 库周检更新` | `alphasun_ip2region 威胁情报每日更新` |
| ID | `636bd21a-bae2-4385-852e-80f15ce78b5b` | 见 `automation_update --mode=list` |
| 规则 | `FREQ=WEEKLY;BYDAY=MO;BYHOUR=9;BYMINUTE=0` | `FREQ=DAILY;BYHOUR=9;BYMINUTE=30`（GMT+8） |
| 实际命令 | `python ".../scripts/update.py" --json` | `python ".../scripts/threat_update.py" --json` |

两个脚本均不依赖宿主运行；脱离宿主时可用系统计划任务（如 Windows 任务计划程序 / cron）指向对应脚本。

### 4.4 威胁库机制（每日）

```
逐源 GET（带 If-None-Match）
  ├─ 新鲜度校验（正文 Last updated / Last update 或 HTTP Last-Modified）
  │    └─ 超阈值 → stale，剔除该源（不使用陈旧数据）
  ├─ ETag 一致 → unchanged，沿用上次解析结果
  └─ 有变化 → 解析 IP / CIDR → 过滤私网/保留地址 → 按类别与来源聚合
                                     └─ 写入 threat_ips.db.part
                                          ├─ PRAGMA integrity_check + 条目数校验
                                          ├─ 备份旧库到 data/threat_ips.*.db.bak
                                          └─ os.replace 原子替换 + 写 threat_version.json + 追加日志
```

| 来源 ID | 名称 | 默认类别 | 新鲜度阈值 | 许可 / 使用边界 |
| --- | --- | --- | --- | --- |
| `blocklist_de` | Blocklist.de | `attack` 攻击源 | 14 天 | free for use；Fail2Ban 攻击上报 |
| `et_compromised` | ET Compromised | `compromised` 失陷主机 | 21 天 | Proofpoint ET Open 免费规则集 |
| `threatview_high` | ThreatView 高可信 | `malicious` 恶意活动 | 7 天 | 社区免费 best-effort，未声明再分发许可，仅内部研判 |
| `ipsum` | IPsum | `aggregated` 多源聚合 | 10 天 | Unlicense；仅取命中 ≥4 个黑名单的地址 |
| `binary_defense` | Binary Defense ATIF | `malicious` 恶意活动 | 14 天 | public use only，不得商业转售 |
| `feodo_c2` | Feodo Tracker | `botnet_c2` 僵尸网络 C2 | 30 天 | abuse.ch 免费清单；2026-03 后上游停更，超阈值自动剔除 |
| `local_custom` | 本地自定义情报 | `scam_phishing` 钓鱼/诈骗关联 | 不适用 | 可选 `data/custom_scam_ips.txt`，每行一个 IP 或 CIDR，`#` 注释 |

**关于「电讯诈骗 IP」**：公开互联网无专门的实时免费电诈 IP 清单；CNCERT / 反诈侧主要为通报文章或单 IP 查询，不能自动化批量拉取。本技能以「钓鱼/诈骗关联地址」类别承接，并预留 `data/custom_scam_ips.txt` 供内部核实 IOC 导入。

**类别标签**（输出统一以「疑似」开头）：`attack` 攻击源、`compromised` 失陷主机、`malicious` 恶意活动地址、`botnet_c2` 僵尸网络控制端、`scam_phishing` 钓鱼/诈骗关联地址、`aggregated` 多源黑名单命中地址、`proxy` 匿名代理出口、`custom` 本地自定义情报地址。

**容错**：任一源 `network_error` / `failed` 时，只要有其他可用源就继续重建；全部源均不可用时**保留现有威胁库**。所有失败均不影响归属地 xdb 与本地查询。

```bash
python scripts/threat_update.py --check      # 仅检查远端变化与新鲜度
python scripts/threat_update.py --json       # 拉取并原子替换威胁库
python scripts/threat_update.py --force      # 忽略 ETag 强制重建
```

## 五、打包与安装

```bash
python scripts/pack.py                  # 默认：zip 根布局 + 全量离线库（含威胁库）
python scripts/pack.py --wrapped       # 备选：{skill-name}/ 包裹布局（官方图示）
python scripts/pack.py --slim          # 备选：排除 xdb 与 threat_ips.db 的瘦身包
python scripts/pack.py --verify        # 只校验已有的 zip
```

`pack.py` 在打包前强制校验：8 个必填 frontmatter 字段、目录层级 ≤2、必需文件齐备；打包后校验包内 SKILL.md 位置、层级与 xdb 完整性。

**已知不确定性（据实记录）**：

- 宿主平台技能文档（`https://open.workbuddy.cn/docs/skill`）的图示为 `{skill-name}/` 包裹一层，但**页面未明确 zip 内顶层结构**，也未提及包大小上限与安装落地路径。
- 第三方实测资料（GitHub `tramito-skill` 安装指引、ima.qq.com 相关文档）称「SKILL.md 必须位于 zip 根目录，不得有包裹目录」，并提到「宿主 zip ≤ 1.5 MB」。这两点**未在官方页面得到证实**，且第三方之间对包裹层的说法互相矛盾。
- 因此默认产出**根布局 + 全量包**；若开放平台上传解析失败，用 `--wrapped` 重打一次；若因大小被拒，用 `--slim` 生成瘦身包（安装后首次需联网执行 `update.py` 与 `threat_update.py` 拉取数据，会破坏「装完即用」）。
- 开放平台另需表单独立上传技能图标（512×512、建议 ≤500 KB，不放在 zip 内）——此为第三方资料所述，官方页面未提及。

## 六、六层自检

```bash
python scripts/selftest.py
```

| 层 | 验证内容 |
| --- | --- |
| 1 结构 | 目录层级 ≤2、无 `vendor/` / `logs/` / `data/backup/` 过时目录、SKILL.md 8 个官方必填字段齐全 |
| 2 静态 | `ip_query.py`、`threat_store.py`、`region_reverse.py` 与 `ip_calc.py` 均无 `socket`/`urllib`/`requests`/`http.client`/`urlopen`（网络能力集中隔离在 `dns_resolve.py`）；10 个运行时源码无硬编码外部路径 |
| 3 完整性 | 16 个必需文件、`version.json` 有效、xdb 头部版本与 `verify_from_file` 通过、威胁库存在时做 SQLite 完整性校验 |
| 4 动态断网 | patch 掉 `socket.socket` / `getaddrinfo` / `urlopen` 后，IPv4/IPv6 命中、未命中、非法输入、批量复现、威胁命中判定、`--info` 全部可用；另验证域名判定边界与降级链路、断网下地区反查与导出、IP 分类/四大计算/子网划分/同网段/超网/VLSM 与容错降级（共 44 项） |
| 5 可移植 | 从任意工作目录用绝对路径调用正向查询与按地区反查均成功 |
| 6 零残留 | 无 `__pycache__` / `.part` / 更新锁；xdb 备份 ≤6（保留上限 5 + 1 容忍历史遗留）、威胁库备份 ≤3 |

## 七、排障

| 现象 | 处置 |
| --- | --- |
| `缺少离线库 xxx.xdb` | 执行 `update.py` 重新拉取；`--check` 不修复缺失库 |
| 威胁库缺失或 `threat_ips.db` 损坏 | 执行 `threat_update.py --json` 重建；期间归属查询不受影响 |
| 移动/安装后查不到 | 脚本以 `__file__` 相对定位，**整目录一起移动即可**；仅自动化里的绝对路径需同步 |
| `query_failed` | xdb 与 binding 版本不匹配或损坏。先 `--info`，再 `update.py --force` |
| 域名报 `dns_error` | 先确认网络与本机 DNS；离线环境可在 `data/hosts.txt` 增加 `IP 域名` 静态映射，或传 `--no-dns` 禁用联网解析 |
| 域名解析慢 | 用 `--dns-timeout 2` 缩短等待；网络不可用时同批后续域名会自动短路降级 |
| 域名解析出多个 IP | 属 A/AAAA 全量展开（IPv4 优先），每个 IP 各占一条查询结果；`resolved_ips` 列出全部解析结果 |
| 按地区反查数量多 | 文本默认仅展示前 20 条；用 `--json` 获取全量，或 `--export 清单.csv/.md` 导出 |
| IP 计算返回 `error`（退出码 2） | 按中文提示修正输入：非法 IP、非连续掩码（必须为连续 1 后接连续 0）、子网数非 2 的幂、VLSM 父网空间不足、IPv4/IPv6 混用 |
| 更新报 `network_error` | 无法访问对应上游；**现有离线库继续可用**，恢复后重跑 |
| 某源报 `stale` | 上游停更或超阈值，已自动剔除；检查该源官网确认是否迁移 |
| `已有更新任务在运行` | 锁存在且未过期（30 分钟）；确认为残留后删除 `data/.update.lock` 或 `data/.threat_update.lock` |
| IPv6 大量未命中 | 开源 v6 数据覆盖有限，属数据边界 |
| 上传 zip 解析失败 | 依次尝试 `pack.py --wrapped`、`pack.py --slim`；仍失败按官方页面提供的联系方式咨询运营 |

## 八、维护与合规

- **归属地上游**：`https://github.com/lionsoul2014/ip2region`（默认分支 `master`），数据源 `data/ip2region_v4.xdb`、`data/ip2region_v6.xdb`。
- **绑定源码**：官方 `binding/python/ip2region/` 的 `util.py`、`searcher.py` 平铺进 `scripts/`；`searcher.py` 仅把原有的包内导入改为平铺模块 `ip2region_util`，**查询算法未改动**。`__init__.py`、`py.typed` 因取消包结构而移除。
- **许可提示**：GitHub 对上游返回 `NOASSERTION`（未自动识别 SPDX），源码头标注 Apache-2.0 风格许可。**商用或二次分发前请自行查阅上游 LICENSE**。威胁源许可见 §4.4，部分源仅允许内部使用，不得转售或公开再分发。
- **日志**：`data/update.log`、`data/threat_update.log` 追加写入，只记录更新动作，不记录查询内容（避免留存 IP 敏感信息）。
- **目录整洁**：可安全删除 `data/update.log`、`data/threat_update.log`、`data/*.xdb.bak`、`data/threat_ips.*.db.bak`、`data/*.part`、两个 `.lock` 文件、`__pycache__/`，不影响查询。

## 九、元数据

| 项目 | 值 |
| --- | --- |
| 目录 | `D:/SynologyDrive/Workspace/alphasun_ip2region` |
| 版本 | 1.6.1（安全整改：零进程派生、显式安全合规声明；此前为 1.6.0） |
| 归属地数据基线 | 2026-11-11，见 `data/version.json` |
| 威胁库 | `data/threat_ips.db`，每日增量聚合，见 `data/threat_version.json` |
| 域名解析 | `scripts/dns_resolve.py`，本地 `data/hosts.txt` 优先 + 系统 `getaddrinfo` 兜底，支持 `--no-dns` / `--dns-timeout` |
| 按地区反查 | `scripts/region_reverse.py`，零网络只读扫描 xdb 分段索引；`ip_query.py --region` 为统一入口 |
| IP 运算 | `scripts/ip_calc.py`，标准库 `ipaddress`，零网络；自然语言意图由 `SKILL.md` 编排 |
| 运行环境 | Python 3.9+ 标准库（实测 3.13.14） |
| 层级约束 | 根目录 + 一层子目录，所有文件深度 ≤2（含运行时产物） |
