# alphasun-ip2region · IP地址查询和规划专家（专家插件）

分类：`02-Engineering` —— 主要输出物为 IP 地址查询、子网/CIDR/VLSM 计算结果与网络规划，服务网络工程场景。

## 能力介绍

专注 IP 地址查询、规划与网络计算，支持自然语言完成子网划分、CIDR/VLSM、路由聚合及 IP 离线数据查询，并提供疑似威胁 IP 地址数据。

- **自然语言 IP 运算**（`skills/alphasun_ip2region/scripts/ip_calc.py`）：地址结构与分类、四大基础计算、子网划分、同网段判断、CIDR/VLSM、超网合并、进制转换；纯标准库、零网络。
- **离线归属查询**（`scripts/ip_query.py`）：IPv4/IPv6 城市/运营商归属；域名先查本地 hosts，再按需系统解析并可断网降级。
- **疑似威胁 IP 数据**（`scripts/threat_store.py`）：多源公开情报聚合的「疑似」威胁说明，本地 SQLite，零网络。
- **按地区反查 IP 段**（`--region` / `region_reverse.py`）：国家/省/市/运营商四级过滤、相邻段合并、CSV/Markdown 导出。
- **容错降级**：非法输入、非连续掩码、VLSM 空间不足、IPv4/IPv6 混用等均输出结构化中文错误；数据缺失不影响 IP 运算。

## 目录结构

```
alphasun-ip2region/
├── .codebuddy-plugin/plugin.json   # 专家元数据（categoryId: 02-Engineering）
├── agents/alphasun-ip2region.md    # 专家角色定义（自然语言 → 确定性脚本编排）
├── avatars/expert.png              # 512×512 头像
└── skills/alphasun_ip2region/      # 内嵌完整 1.6.0 技能（含离线数据）
```

## 安装与使用

**在以下目录可以技能方式安装**
https://github.com/net2net2net/alphasun-ip2region/skills/alphasun_ip2region/

**一键安装**（纯标准库、零网络；`--verify` 安装后自动跑 44 项自检）：

```bash
python install.py workbuddy-expert     # WorkBuddy 专家插件：复制到 my-experts/plugins 并注册
python install.py workbuddy-skill      # 仅安装技能到 ~/.workbuddy/skills/
python install.py claude               # Claude Code：~/.claude/skills/
python install.py generic --dest <dir> # 任意支持 SKILL.md 的智能体
```

安装器会先校验技能完整性（必需文件清单，威胁库可选缺失并降级提示），复制时排除
`__pycache__` 与 `.bak/.log/.part` 临时文件。

**手动安装**：将本目录放入 `~/.workbuddy/plugins/marketplaces/my-experts/plugins/`
并通过 expert-manager 的 `register_expert.py` 注册到 `marketplace.json`。

**其他智能体**：读取根目录 `AGENTS.md` 即可获得完整身份、命令入口与约束。为便于不同宿主识别，本包提供三类跨平台入口：

- **根级 `SKILL.md`**：把整个目录拷入任何支持 `SKILL.md` 规范的智能体技能目录即可使用（入口转发到 `skills/alphasun_ip2region/`）；
- **`.claude-plugin/plugin.json`**：Claude Code 插件元数据，支持插件机制的宿主可直接识别 `skills/alphasun_ip2region`；
- **`.codebuddy-plugin/plugin.json`**：WorkBuddy 专家元数据（专家中心 / my-experts 市场）。

技能本体自包含于 `skills/alphasun_ip2region/`（纯标准库、零外部路径依赖），上述任一方式均零配置可用。

## 目录深度

安装载体（`.codebuddy-plugin/`、`agents/`、`avatars/`）≤ 2 层；`skills/alphasun_ip2region/`
内的 `scripts/`、`data/`、`references/` 为第 3–4 层，系 WorkBuddy 专家规范强制布局
（`skills/<技能名>/SKILL.md`），技能独立安装时自身仅 2 层，已是最扁合规结构。

## 版本

- 专家插件：1.6.1（与内嵌技能 alphasun_ip2region 1.6.1 同步）
- 离线数据：IPv4 xdb 2026-12-28、IPv6 xdb 2026-12-21、威胁库 2026-12-28
