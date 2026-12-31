---
name: alphasun_ip2region
display_name: IP 归属查询
display_name_en: IP Geolocation
description: "离线优先查询 IPv4/IPv6 归属地与「疑似」威胁情报说明，支持 DNS 域名解析后查 IP、按地区反查 IP 段，以及自然语言驱动的 IP 地址运算（A/B/C/D/E 分类、公私有判定、网络地址/广播地址/可用范围/主机数、子网划分、同网段判断、CIDR/VLSM/超网合并），零第三方依赖。触发词：查一下这个IP、IP归属地、IP查询、域名查IP、查域名归属、按地区查IP、反查IP、某城市IP段、子网划分、网络地址、广播地址、可用IP范围、主机数、同网段、CIDR、VLSM、路由聚合、IP计算、离线查IP、批量查IP、IP威胁、恶意IP、ip2region、更新IP库、更新威胁库、IP库版本。"
description_zh: "离线优先的 IPv4/IPv6 归属、疑似威胁查询与确定性 IP 运算：零第三方依赖、零外部路径依赖；IP 字面量、地区反查与全部 IP 计算均零网络调用，域名先查本地 hosts 映射、未命中再用系统解析器并支持断网降级；支持自然语言提出子网划分、CIDR/VLSM、路由聚合与四大基础计算，由确定性引擎复现结果。附带归属地库 ETag 周检更新器与威胁库每日增量更新器。"
description_en: "Offline-first IPv4/IPv6 geolocation, suspected-threat lookup, reverse region-to-IP lookup and deterministic IP arithmetic. Zero third-party and external path dependencies. IP literals, reverse scans and all IP calculations make no network calls; domains are resolved via local hosts first, then the system resolver with automatic offline degradation. Handles natural-language requests for subnetting, CIDR/VLSM, route aggregation and core network/broadcast/host calculations via a reproducible engine."
examples_zh:
  - "查一下 1.2.3.4 的归属地和威胁情况"
  - "查一下 163.com 解析出的 IP 归属地和威胁情况"
  - "按地区查一下广东省湛江市有哪些 IP 段"
  - "192.168.1.10 掩码 255.255.255.192 的网络地址、广播地址、可用范围和主机数是多少"
  - "把 192.168.1.0/24 划分成 4 个子网，并按 A:50,B:20,C:10 做 VLSM 规划"
  - "批量查询 ips.txt 里所有 IP 与域名的归属地与疑似威胁说明"
  - "把离线 IP 库和威胁库更新到最新版"
examples_en:
  - "Look up the location and suspected threat of 1.2.3.4"
  - "Resolve 163.com and look up the location and threat of its IPs"
  - "List IP ranges belonging to a given city or province"
  - "Compute network address, broadcast, usable range and host count for 192.168.1.10/26"
  - "Split 192.168.1.0/24 into 4 subnets and plan VLSM for 50, 20, 10 hosts"
  - "Batch query IPs and domains listed in ips.txt with threat annotations"
  - "Update the offline geolocation and threat databases"
version: 1.6.1
author: "alphasun"
allowed-tools: Bash,Read
metadata:
  tags:
    - ip2region
    - 离线IP查询
    - IP查询
    - IP归属
    - IP定位
    - IP威胁
    - 恶意IP
    - 威胁情报
    - DNS域名查询
    - 域名解析
    - 按地区反查IP
    - 反查IP段
    - IP运算
    - 子网划分
    - CIDR
    - VLSM
    - 路由聚合
    - IPv4
    - IPv6
    - 网络安全
    - 情报研判
    - standalone
    - offline-first
  triggers:
    - "查一下这个IP"
    - "IP归属地"
    - "IP 归属查询"
    - "查一下这个域名"
    - "域名解析成IP"
    - "域名归属"
    - "按地区反查IP"
    - "某城市有哪些IP"
    - "查IP段"
    - "子网划分"
    - "网络地址和广播地址"
    - "可用IP范围"
    - "主机数量"
    - "是否同一网段"
    - "CIDR"
    - "VLSM"
    - "超网合并"
    - "路由聚合"
    - "IP计算"
    - "IP威胁"
    - "恶意IP"
    - "离线查IP"
    - "批量查IP"
    - "IP 定位"
    - "ip2region"
    - "更新IP库"
    - "更新威胁库"
    - "更新离线IP数据"
    - "IP库版本"
  entry: scripts/ip_query.py
  engine: "scripts/ip2region_util.py + scripts/ip2region_searcher.py + scripts/threat_store.py + scripts/dns_resolve.py + scripts/region_reverse.py + scripts/ip_calc.py"
---

# IP 归属与疑似威胁查询（技能：alphasun_ip2region）

把 `https://github.com/lionsoul2014/ip2region` 的查询能力完整搬到本机，并叠加公开免费威胁情报聚合库、DNS 域名解析与按地区反查 IP 段能力：**离线优先、零第三方依赖、零外部路径依赖**，IPv4 与 IPv6 自动识别，实测单次归属查询约 47–110 μs。

**联网边界**：IP 字面量查询、按地区反查与全部 IP 运算**始终零网络调用**；输入域名时先查可选本地 `data/hosts.txt`（零网络），未命中再调用系统解析器 `socket.getaddrinfo`（A/AAAA 双栈），解析出的每个 IP 再查本地归属与威胁库。`--no-dns` 禁用联网 DNS，仅用本地映射；网络异常或解析超时会自动降级，并在输出中标注「已联网」或「离线」。

威胁说明统一以「疑似」开头，注明威胁类别与命中来源，属多源 OSINT 研判参考，**不是最终定性**；公开互联网无专门「电讯诈骗 IP」实时源，可通过可选 `data/custom_scam_ips.txt` 接入内部或人工核实的电诈/钓鱼清单。

本版本按通用技能规范整改：**目录层级 ≤ 2**，`SKILL.md` 补齐必填字段，可执行脚本归入 `scripts/`，参考资料归入 `references/`，并可通过 `scripts/pack.py` 产出可上传安装的 zip 包。兼容 WorkBuddy 技能规范与任意支持 `SKILL.md` 的智能体技能目录。

**安全合规**：全技能零进程派生（无 `subprocess`/`os.system`，自检亦在进程内完成）、无 `eval`/`exec` 动态执行、无代码混淆、无硬编码密钥；文件写入仅限两类——更新器写技能内 `data/`、`region_reverse.py --export` 写用户显式指定路径；联网仅限三个授权点（域名解析、归属地更新 `raw.githubusercontent.com`、威胁更新 6 个公开免费情报源），全部为单向下载数据，不上传任何用户数据。

## 目录结构（两层）

```
alphasun_ip2region/
├── SKILL.md                     技能定义（本文件）
├── scripts/                     可执行脚本
│   ├── ip_query.py              归属 + 疑似威胁查询 CLI（IP 零网络）
│   ├── threat_store.py          本地威胁库只读引擎（零网络）
│   ├── dns_resolve.py           DNS 解析（本地 hosts 优先 + 系统解析器）
│   ├── region_reverse.py        按地区反查 IP 段引擎（零网络）
│   ├── ip_calc.py               IP 地址确定性计算引擎（零网络）
│   ├── update.py                归属地 xdb 更新器（周检联网点）
│   ├── threat_update.py         威胁情报多源更新器（每日联网点）
│   ├── selftest.py              六层自检
│   ├── pack.py                  安装包构建与校验
│   ├── ip2region_util.py        官方 binding · util
│   └── ip2region_searcher.py    官方 binding · searcher
├── references/                  参考资料
│   └── technical.md             技术细节
└── data/                        离线数据（文件均平铺）
    ├── ip2region_v4.xdb         IPv4 库 11.1 MB
    ├── ip2region_v6.xdb         IPv6 库 37.3 MB
    ├── version.json             归属地库 ETag / SHA256 / 基线
    ├── threat_ips.db            威胁情报库（SQLite，精确 IP + CIDR 区间）
    ├── threat_version.json      威胁库来源 ETag / SHA256 / 计数
    ├── custom_scam_ips.txt      可选：本地电诈/钓鱼/自定义 IP 清单
    └── hosts.txt                可选：本地域名→IP 静态映射（离线优先，兼容 /etc/hosts 格式）
```

所有命令以**技能根目录**为当前工作目录；也可用绝对路径 `python <SKILL_DIR>/scripts/ip_query.py ...`。脚本以 `__file__` 相对定位，从任意工作目录调用均可用。运行时产物（日志、备份、锁、临时文件）也平铺在 `data/`，不产生第三层目录。

## 当用户需要查询 IP / 域名归属地与疑似威胁时，按以下步骤执行

1. 从用户语句中提取 IP 与域名列表，允许 IPv4、IPv6、域名混合，也支持中文 IDN 域名。
2. 执行：
   ```bash
   python scripts/ip_query.py <IP或域名1> <IP或域名2> ... --json
   ```
   批量来源改用 `--file ips.txt`（每行一个 IP 或域名，支持 `#` 注释）或 `--stdin` 管道。
   离线场景可加 `--no-dns`（仅用本地 `data/hosts.txt` 映射）或 `--dns-timeout 2` 缩短等待。
3. 读取 JSON 的 `results`：除原有 `ip / version / region / found / country / province / city / isp / country_code / error` 外，每条新增 `threat_hit / threat_suspected / threat_suspected_label / threat_categories / threat_sources / threat_source_count / threat_score / threat_note / threat_last_seen / threat_db_updated_at`；域名输入另有 `input / input_type / domain / resolved_ips / dns_status / dns_resolved / dns_offline / dns_elapsed_ms / dns_method`。
4. 读取 JSON 的 `offline` / `dns_used` / `dns_queries` 判断本次是否发生联网解析，以及 `database_stats`（`geo_database` 与 `threat_database` 分 IPv4/IPv6 的 `segment_count`、`ip_count`、`range_count`、`total_entries` 与 `updated_at`）。
5. 以**中文表格**作答，展示归属地并附「疑似…」威胁说明与命中来源，末尾附 DNS 解析摘要（含离线/联网路径标注）与分 IPv4/IPv6 的数据库总数及更新时间；`found=false` 表示归属未命中（不是错误），`threat_suspected=false` 表示未命中威胁库；`error="invalid_ip"` 表示输入非法，`error` 含 `dns_error` / `dns_disabled` 表示域名解析失败或已禁用联网 DNS。
6. 威胁结论必须保留「疑似」「公开情报聚合」「非最终定性」措辞，不得表述为已确认的恶意归属；默认不向用户展示原始 JSON，仅在需要核对时展示。

## DNS 解析与降级策略

- **离线优先**：先在 `data/hosts.txt` 查找静态映射（兼容 `/etc/hosts` 格式：`IP 域名 [别名...]`，`#` 注释），命中即零网络返回 `method=local_hosts`；该文件缺省不存在，不引入任何虚构映射。
- **联网兜底**：本地未命中时调用系统 `socket.getaddrinfo`（默认超时 3 秒，可 `--dns-timeout` 调整），A/AAAA 双栈去重后按 IPv4 优先排序，逐 IP 查本地库。
- **降级处理**：`--no-dns` 仅禁用联网 DNS（本地映射仍可用）；断网、NXDOMAIN、超时均返回结构化错误，不影响同批其他输入；一旦判定网络不可用，后续域名直接短路跳过，避免批量卡死。
- **审计透明**：JSON 顶层 `offline` / `dns_used` 与文本摘要明确标注每次解析走「离线」还是「联网」路径。

## 当用户需要按地区反查 IP 段时，按以下步骤执行

1. 从用户语句中提取地区条件，支持国家 / 省份 / 城市 / 运营商（最多 4 级），可用 `|`、`/` 或空格分隔（如 `中国|广东省|湛江市`、`中国/广东省/湛江市`），也可只给单一关键词（如 `湛江市`）。
2. 执行：
   ```bash
   python scripts/ip_query.py --region 中国/广东省/湛江市 --json
   ```
   可选参数：`--ip-version IPv4|IPv6|all`、`--isp 电信`、`--merge`（合并相邻同归属段）、`--limit N`（文本展示条数，默认 20，0 为全部）、`--export 清单.csv`（或 `.md` 导出完整清单）。也可直接运行 `python scripts/region_reverse.py --region ...`。
3. 读取 JSON 的 `mode="region_reverse"`、`offline=true`、`count`、`by_version`、`filter`、`results`（每条含 `start_ip / end_ip / address_count / country / province / city / isp / country_code / region`），以及 `database_stats`。
4. 以**中文表格**作答：先给出 IPv4/IPv6 段数汇总，再展示代表性 IP 段；条目较多时提示使用 `--export` 导出完整清单并交付文件，不把数百行挤压在对话中。
5. 口径说明：xdb 按分段索引存储，结束 IP 取下一段起始 IP − 1；IPv6 分段的 `address_count` 仅为区间逻辑长度，不代表实际分配规模；归属地仍为城市/运营商粒度，不含 ASN 或精确物理位置。

## 当用户需要 IP 运算或网络规划时，按以下步骤执行

**执行原则**：用户可用自然语言描述需求；**不得心算或直接凭记忆给出网络地址、广播地址、主机数或子网划分结果**，必须先从语句中提取参数并调用 `scripts/ip_calc.py`（Python 标准库 `ipaddress`，零网络、结果确定可复现）。关键参数缺失或有歧义时先向用户确认；工具返回 `error` 时按中文提示说明原因，不自行编造结果。

| 自然语言意图 | 调用命令 |
| --- | --- |
| 地址结构、二进制、A/B/C/D/E 分类、默认掩码、公有/私有/保留/组播/回环判定 | `python scripts/ip_calc.py info <IP>` |
| 已知 IP 与掩码，求网络地址 / 广播地址 / 可用范围 / 主机数 | `python scripts/ip_calc.py subnet <IP/前缀或IP> [--mask 掩码] [--prefix N] [--binary]` |
| 借位划分、按子网数划分、按每子网主机数划分 | `python scripts/ip_calc.py split <父网CIDR> --new-prefix N \| --subnets N \| --hosts-per-subnet N` |
| 判断两个 IP 是否同一网段、走交换机还是路由器 | `python scripts/ip_calc.py same <IP1> <IP2> <掩码或前缀>` |
| 多个连续子网合并 / 路由聚合 / 超网 | `python scripts/ip_calc.py supernet <CIDR1> <CIDR2> ...` |
| VLSM：按多组主机需求分配不同长度子网 | `python scripts/ip_calc.py vlsm <父网CIDR> --requirements A:50,B:20,C:10` |
| 点分十进制 / 二进制 / 整数 / 十六进制互转 | `python scripts/ip_calc.py convert <IP>` 或 `--integer N --version 4\|6` |

所有子命令均支持末尾 `--json`。输出以**中文表格/条目**作答，保留「疑似」威胁口径不变。

**容错与降级**：非法 IP、非连续掩码、非 2 的幂子网数、VLSM 空间不足、IPv4/IPv6 混用均返回结构化中文错误与退出码 2；IPv6 无广播地址、不适用 `2^主机位 − 2` 规则，脚本会明确标注；`/31`（RFC 3021 点对点）与 `/32`（单机路由）按特殊口径处理并附说明。计算引擎不依赖 xdb 或威胁库，任何库缺失、损坏或更新失败均不影响 IP 运算。

## 当用户需要更新离线库时，按以下步骤执行

1. 归属地库（周检）：`python scripts/update.py --json`，解析 `summary` 与 `results`，只报告 `updated` / `unchanged` / `network_error` / `failed`。
2. 威胁库（每日）：`python scripts/threat_update.py --json`，解析 `summary`、`sources` 与 `database`，关注每源 `updated` / `unchanged` / `stale` / `network_error` / `failed` / `loaded` / `absent`。
3. 任一 `network_error` 或 `failed` 均须明确说明「现有离线库已保留，查询不受影响」；**不要**删除或重建 `data/`，不要修改脚本，不要用其他来源替换数据。

## 当用户需要检查技能状态时

```bash
python scripts/ip_query.py --info        # 归属地库 + 威胁库状态（不联网）
python scripts/selftest.py               # 六层自检，含层级与必填字段校验
python scripts/threat_update.py --check  # 仅检查威胁情报源变化与新鲜度（联网）
```

## 当用户需要生成安装包时

```bash
python scripts/pack.py               # 默认：zip 根布局 + 全量 46 MB 离线库
python scripts/pack.py --wrapped     # 备选：官方图示的 {skill-name}/ 包裹布局
python scripts/pack.py --slim        # 备选：瘦身包（首次运行需联网拉数据）
python scripts/pack.py --verify      # 校验已有包
```

## 约束

- **零第三方依赖**：全部脚本仅使用 Python 标准库，不安装任何 pip 包；全部资源已随技能落盘。
- **离线路径（`ip_query.py` + `threat_store.py` + `region_reverse.py` + `ip_calc.py`）禁止联网**；仅 `dns_resolve.py` 在域名本地映射未命中时调用系统解析器，且必须可降级、可关闭。
- 目录层级必须保持 **≤ 2**；日志、备份、锁、临时文件一律平铺在 `data/`，不得新建子目录。
- 上游归属地数据为城市/ISP 粒度，不含 ASN、经纬度，不要据此推断精确物理位置。
- 威胁情报为公开免费源的聚合研判，存在误报与时效延迟；`threat_score` 为多源命中强度，不是权威风险评分，禁止直接作为封禁或定性依据。
- 公开互联网无专门「电讯诈骗 IP」实时免费源；如需该类精准标注，可在 `data/custom_scam_ips.txt` 维护内部核实清单。
- 不记录查询内容，避免留存 IP 敏感信息。

## 详细参考

完整字段说明、更新机制、六层自检、排障、安装包布局与大小限制的不确定性、许可与合规，见 @references/technical.md。
