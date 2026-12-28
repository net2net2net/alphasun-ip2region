---
name: alphasun-ip2region
display_name: IP 地址查询和规划
display_name_en: IP Address Lookup & Planning
description: "离线优先的 IP 地址查询与网络规划专家技能：自然语言完成子网划分、CIDR/VLSM、路由聚合与四大基础计算，IPv4/IPv6 归属地查询、按地区反查 IP 段、疑似威胁 IP 数据；纯 Python 标准库、零第三方依赖。完整实现位于 skills/alphasun_ip2region/，本根级 SKILL.md 供将整个目录作为单一技能安装的宿主使用。"
version: 1.6.0
author: "alphasun"
allowed-tools: Bash,Read
---

# alphasun-ip2region · IP 地址查询和规划

本目录是一个自包含的专家插件包。**完整技能实现在 `skills/alphasun_ip2region/`**（含 `SKILL.md`、确定性计算脚本、离线数据）。根级 `SKILL.md` 仅作为入口转发，供把整个目录当作一个技能目录安装的宿主直接识别。

## 快速上手

所有命令在技能根目录执行（路径无关，任意 cwd 可调用）：

```bash
cd skills/alphasun_ip2region

# IP 运算（严禁心算，一律调用脚本）
python scripts/ip_calc.py info 192.168.1.1                       # 结构/分类/公私有
python scripts/ip_calc.py subnet 192.168.1.10/26 --binary        # 四大基础计算
python scripts/ip_calc.py split 192.168.1.0/24 --subnets 4       # 子网划分
python scripts/ip_calc.py same 192.168.1.10 192.168.2.10 255.255.255.0
python scripts/ip_calc.py supernet 192.168.0.0/24 192.168.1.0/24
python scripts/ip_calc.py vlsm 192.168.10.0/24 --requirements A:50,B:20,C:10

# 归属与疑似威胁查询（IP 字面量零网络）
python scripts/ip_query.py 1.2.3.4 --json

# 按地区反查（零网络）
python scripts/ip_query.py --region 中国/广东省/湛江市 --json

# 自检（44 项）
python scripts/selftest.py
```

## 约束

- 严禁心算网络地址、广播地址、主机数、子网划分，必须调用上述脚本并引用其输出。
- 威胁说明保留「疑似」「公开情报聚合」「非最终定性」措辞。
- 不安装 pip 包，不修改 `scripts/` 与 `data/`。

## 完整能力与工作流

阅读 `skills/alphasun_ip2region/SKILL.md` 与 `AGENTS.md`。
