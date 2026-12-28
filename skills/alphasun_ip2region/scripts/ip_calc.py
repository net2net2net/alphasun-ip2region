#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alphasun_ip2region - 确定性 IP 地址计算引擎（纯标准库，零网络）。

覆盖：地址结构与分类、四大基础计算（网络地址/广播地址/可用范围/主机数）、
子网划分、同网段判断、CIDR / VLSM / 超网合并、进制转换。
自然语言意图由 SKILL.md 编排层提取参数，本脚本只做确定性计算，保证可复现。
"""
from __future__ import annotations

import sys
sys.dont_write_bytecode = True  # 运行时不生成 __pycache__，保持技能目录干净

import argparse
import ipaddress
import json
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent

RFC1918 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
SPECIAL_V4 = {
    "255.255.255.255/32": "受限广播地址（Limited Broadcast）",
    "0.0.0.0/8": "本网络（Unspecified / 所有网段）",
    "127.0.0.0/8": "回环地址（Loopback）",
    "169.254.0.0/16": "链路本地地址（APIPA / Link-Local）",
    "100.64.0.0/10": "运营商级 NAT（CGNAT，RFC 6598）",
    "192.0.0.0/24": "IETF 协议分配",
    "192.0.2.0/24": "文档示例（TEST-NET-1）",
    "198.18.0.0/15": "基准测试",
    "198.51.100.0/24": "文档示例（TEST-NET-2）",
    "203.0.113.0/24": "文档示例（TEST-NET-3）",
    "224.0.0.0/4": "组播地址（Class D）",
    "240.0.0.0/4": "保留地址（Class E）",
}


class CalcError(Exception):
    """面向用户的中文计算错误，不暴露 Python 栈。"""


def _json_dump(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _bits(addr, version: int) -> str:
    raw = addr.packed
    if version == 4:
        return " ".join(format(byte, "08b") for byte in raw)
    return " ".join(
        format(int.from_bytes(raw[i:i + 2], "big"), "016b")
        for i in range(0, len(raw), 2)
    )


def _usable_range(net) -> str:
    """可用主机范围，处理 /31、/32 与 IPv6 /127、/128 边界。"""
    if net.prefixlen >= net.max_prefixlen:
        return str(net.network_address)
    if net.version == 4 and net.prefixlen == 31:
        return "%s – %s" % (net.network_address, net.broadcast_address)
    if net.version == 6 and net.prefixlen >= 127:
        return str(net.network_address)
    return "%s – %s" % (net.network_address + 1, net.broadcast_address - 1)


def _ip(text: str):
    try:
        return ipaddress.ip_address(text.strip())
    except ValueError:
        raise CalcError("无效的 IP 地址：%s（IPv4 需 4 段 0-255，IPv6 需合法十六进制分组）" % text)


def _mask_to_prefix(addr, text: str) -> int:
    text = (text or "").strip()
    if text.startswith("/"):
        text = text[1:]
    if text.isdigit():
        prefix = int(text)
        max_bits = addr.max_prefixlen
        if prefix < 0 or prefix > max_bits:
            raise CalcError("前缀长度必须为 0–%d，当前为 %d" % (max_bits, prefix))
        return prefix
    try:
        mask = ipaddress.ip_address(text)
    except ValueError:
        raise CalcError("无效的子网掩码或前缀：%s（示例：255.255.255.0 或 /24）" % text)
    if mask.version != addr.version:
        raise CalcError("掩码与 IP 版本不一致：%s vs %s" % (addr.version, mask.version))
    bits = format(int(mask), "0%db" % addr.max_prefixlen)
    if "01" in bits:
        raise CalcError("非连续子网掩码：%s（掩码二进制必须为连续的 1 后接连续的 0）" % text)
    return bits.count("1")


def _network(text: str, mask_text: str | None = None, prefix: int | None = None):
    """解析 IP[/掩码|/前缀]，或 IP + 独立掩码/前缀，返回 (address, network, prefix)。"""
    raw = (text or "").strip()
    if not raw:
        raise CalcError("缺少 IP 地址")
    addr_text, _, inline_mask = raw.partition("/")
    addr = _ip(addr_text)
    if inline_mask:
        if mask_text or prefix is not None:
            raise CalcError("请勿同时指定内联掩码与 --mask / --prefix")
        p = _mask_to_prefix(addr, inline_mask)
    elif prefix is not None:
        p = _mask_to_prefix(addr, str(prefix))
    elif mask_text:
        p = _mask_to_prefix(addr, mask_text)
    else:
        p = addr.max_prefixlen
    return addr, ipaddress.ip_network("%s/%d" % (addr, p), strict=False), p


def _classify_v4(addr) -> dict:
    first = int(addr.packed[0])
    if first == 0:
        klass, default_prefix, desc = "保留（0.x.x.x）", None, "0 段保留，0.0.0.0 代表所有网段"
    elif first <= 126:
        klass, default_prefix, desc = "A 类", 8, "首位固定 0，默认掩码 255.0.0.0"
    elif first <= 191:
        klass, default_prefix, desc = "B 类", 16, "前两位固定 10，默认掩码 255.255.0.0"
    elif first <= 223:
        klass, default_prefix, desc = "C 类", 24, "前三位固定 110，默认掩码 255.255.255.0"
    elif first <= 239:
        klass, default_prefix, desc = "D 类（组播）", None, "前四位固定 1110，无默认子网掩码"
    else:
        klass, default_prefix, desc = "E 类（保留）", None, "前四位固定 1111，实验保留"
    private_nets = [ipaddress.ip_network(n) for n in RFC1918]
    scopes = []
    if any(addr in n for n in private_nets):
        scopes.append("RFC 1918 私有地址（仅局域网使用）")
    if addr.is_loopback:
        scopes.append("回环地址")
    if addr.is_link_local:
        scopes.append("链路本地地址")
    if addr.is_multicast:
        scopes.append("组播地址")
    if addr.is_reserved:
        scopes.append("保留地址")
    if addr.is_unspecified:
        scopes.append("未指定地址（0.0.0.0）")
    if not scopes:
        scopes.append("公有地址（互联网可路由，需全局唯一）" if addr.is_global else "非全局可路由地址")
    special = next((note for cidr, note in SPECIAL_V4.items() if addr in ipaddress.ip_network(cidr)), "")
    return {
        "address_class": klass,
        "class_default_prefix": default_prefix,
        "class_default_mask": str(ipaddress.ip_network("0.0.0.0/%d" % default_prefix).netmask)
        if default_prefix is not None else None,
        "class_description": desc,
        "scopes": scopes,
        "special_note": special,
        "is_private": addr.is_private,
        "is_global": addr.is_global,
    }


def _classify_v6(addr) -> dict:
    scopes = []
    if addr.is_private:
        scopes.append("私有地址（ULA / 本地范围，fc00::/7 等）")
    if addr.is_loopback:
        scopes.append("回环地址（::1）")
    if addr.is_link_local:
        scopes.append("链路本地地址（fe80::/10）")
    if addr.is_multicast:
        scopes.append("组播地址（ff00::/8）")
    if addr.is_unspecified:
        scopes.append("未指定地址（::）")
    if not scopes:
        scopes.append("全局单播地址（全局可路由）" if addr.is_global else "保留/特殊用途地址")
    return {
        "address_class": "IPv6（已废弃 A/B/C/D/E 分类）",
        "class_default_prefix": None,
        "class_default_mask": None,
        "scopes": scopes,
        "special_note": "IPv6 无传统地址分类与广播地址，前缀长度即网络位",
        "is_private": addr.is_private,
        "is_global": addr.is_global,
    }


def cmd_info(args) -> dict:
    addr = _ip(args.ip)
    detail = _classify_v4(addr) if addr.version == 4 else _classify_v6(addr)
    return {
        "command": "info", "offline": True,
        "ip": str(addr), "version": "IPv%d" % addr.version,
        "bits": addr.max_prefixlen,
        "binary": _bits(addr, addr.version),
        "integer": int(addr),
        "hex": "0x%0*x" % (addr.max_prefixlen // 4, int(addr)),
        **detail,
    }


def cmd_subnet(args) -> dict:
    addr, net, prefix = _network(args.target, args.mask, args.prefix)
    version = net.version
    host_bits = net.max_prefixlen - prefix
    if version == 4:
        network_addr = net.network_address
        broadcast_addr = net.broadcast_address
        usable_first = network_addr + 1 if host_bits >= 1 else network_addr
        usable_last = broadcast_addr - 1 if host_bits >= 1 else broadcast_addr
        total = 2 ** host_bits
        usable = max(0, total - 2)
        caveat = []
        if prefix == 32:
            caveat.append("/32 为单机主机路由，无传统网络/广播概念，可用地址按 1 计")
            usable = 1
            usable_first, usable_last = network_addr, network_addr
        elif prefix == 31:
            caveat.append("/31 按 RFC 3021 常用于点对点链路，两端地址均可分配（可用数按 2 计）")
            usable = 2
            usable_first, usable_last = network_addr, broadcast_addr
        broadcast_text = str(broadcast_addr)
        formula = "2^%d − 2 = %s" % (host_bits, format(usable, ",")) if prefix < 31 else caveat[0]
    else:
        network_addr = net.network_address
        broadcast_addr = None
        usable_text = _usable_range(net)
        usable_first, usable_last = (
            usable_text.split(" – ") if " – " in usable_text else (usable_text, usable_text))
        total = 2 ** host_bits
        usable = total  # IPv6 无广播地址，不执行 −2
        broadcast_text = None
        caveat = ["IPv6 无广播地址，不适用「主机数 = 2^主机位 − 2」规则；可用地址数按 2^主机位 计"]
        formula = "2^%d = %s" % (host_bits, format(usable, ","))

    out = {
        "command": "subnet", "offline": True,
        "input": args.target, "ip": str(addr), "version": "IPv%d" % version,
        "prefix": prefix, "netmask": str(net.netmask),
        "wildcard": str(net.hostmask) if version == 4 else None,
        "ip_binary": _bits(addr, version),
        "mask_binary": _bits(net.netmask, version),
        "network_binary": _bits(network_addr, version),
        "network_address": str(network_addr),
        "broadcast_address": broadcast_text,
        "usable_range": "%s – %s" % (usable_first, usable_last),
        "usable_first": str(usable_first), "usable_last": str(usable_last),
        "total_addresses": total, "usable_hosts": usable,
        "host_bits": host_bits, "formula": formula,
        "notes": caveat,
    }
    if args.binary and version == 4:
        a = int(addr); m = int(net.netmask)
        n = int(network_addr)
        b = int(broadcast_addr) if broadcast_addr is not None else n
        out["and_operation"] = {
            "ip": format(a, "032b"),
            "mask": format(m, "032b"),
            "result": format(a & m, "032b"),
            "network_binary": format(n, "032b"),
            "broadcast_binary": format(b, "032b"),
            "host_bits": host_bits,
            "description": "网络地址 = IP AND 掩码（主机位全 0）；广播地址 = 网络地址主机位全置 1",
        }
    return out


def _derive_prefix(net, args) -> int:
    given = [x is not None for x in (args.new_prefix, args.subnets, args.hosts_per_subnet)]
    if sum(given) != 1:
        raise CalcError("请在 --new-prefix、--subnets、--hosts-per-subnet 中恰好选择一个")
    max_bits = net.max_prefixlen
    if args.new_prefix is not None:
        p = _mask_to_prefix(net.network_address, str(args.new_prefix))
        if p < net.prefixlen:
            raise CalcError("新前缀 /%d 不能小于原网络 /%d（那是超网聚合，请使用 supernet）" % (p, net.prefixlen))
        return p
    if args.subnets is not None:
        n = args.subnets
        if n < 1 or (n & (n - 1)) != 0:
            raise CalcError("子网数必须为 2 的整数次幂（如 2、4、8、16），当前为 %s" % n)
        borrow = n.bit_length() - 1
        p = net.prefixlen + borrow
        if p > max_bits:
            raise CalcError("借位 %d 位超出 %s 最大前缀 %d" % (borrow, "IPv4" if net.version == 4 else "IPv6", max_bits))
        return p
    n = args.hosts_per_subnet
    if n < 1:
        raise CalcError("每子网主机数必须 ≥ 1")
    host_bits = 0
    while (2 ** host_bits - (2 if net.version == 4 else 0)) < n:
        host_bits += 1
        if host_bits > max_bits - net.prefixlen:
            raise CalcError("原网络 /%d 无法容纳每子网 %d 个主机" % (net.prefixlen, n))
    return max_bits - host_bits


def cmd_split(args) -> dict:
    _, net, _ = _network(args.network, args.mask, None)
    new_prefix = _derive_prefix(net, args)
    subnets = list(net.subnets(new_prefix=new_prefix))
    borrow = new_prefix - net.prefixlen
    host_bits = net.max_prefixlen - new_prefix
    per_hosts = 2 ** host_bits - (2 if net.version == 4 else 0)
    if net.version == 4 and new_prefix >= 31:
        per_hosts = 2 if new_prefix == 31 else 1
    limit = len(subnets) if args.limit <= 0 else args.limit
    return {
        "command": "split", "offline": True,
        "network": str(net), "version": "IPv%d" % net.version,
        "original_prefix": net.prefixlen, "new_prefix": new_prefix,
        "borrowed_bits": borrow,
        "subnet_count": len(subnets),
        "hosts_per_subnet": max(0, per_hosts),
        "formula": "子网数 = 2^%d = %s；每子网主机数 = 2^%d%s = %s" % (
            borrow, format(len(subnets), ","), host_bits,
            " − 2" if net.version == 4 and new_prefix < 31 else "",
            format(max(0, per_hosts), ",")),
        "shown": min(limit, len(subnets)),
        "subnets": [
            {
                "cidr": str(s), "network_address": str(s.network_address),
                "broadcast_address": str(s.broadcast_address) if s.version == 4 else None,
                "usable_range": _usable_range(s),
            }
            for s in subnets[:limit]
        ],
    }


def cmd_same(args) -> dict:
    ip1 = _ip(args.ip1)
    ip2 = _ip(args.ip2)
    if ip1.version != ip2.version:
        raise CalcError("两个 IP 版本不同（IPv4 与 IPv6 无法直接比较同网段）")
    prefix = _mask_to_prefix(ip1, args.mask)
    net1 = ipaddress.ip_network("%s/%d" % (ip1, prefix), strict=False)
    net2 = ipaddress.ip_network("%s/%d" % (ip2, prefix), strict=False)
    same = net1 == net2
    out = {
        "command": "same", "offline": True,
        "ip1": str(ip1), "ip2": str(ip2), "version": "IPv%d" % ip1.version,
        "prefix": prefix, "netmask": str(net1.netmask),
        "network1": str(net1.network_address), "network2": str(net2.network_address),
        "same_subnet": same,
        "forwarding": "同一网段，可通过交换机二层直接通信" if same
        else "不同网段，需经路由器/三层网关转发",
    }
    if ip1.version == 4:
        m = int(net1.netmask)
        out["binary_and"] = {
            "ip1": format(int(ip1), "032b"),
            "ip2": format(int(ip2), "032b"),
            "mask": format(m, "032b"),
            "network1": format(int(net1.network_address), "032b"),
            "network2": format(int(net2.network_address), "032b"),
        }
    return out


def cmd_supernet(args) -> dict:
    networks = []
    for text in args.networks:
        _, net, _ = _network(text)
        networks.append(net)
    if len({n.version for n in networks}) > 1:
        raise CalcError("不能混合 IPv4 与 IPv6 网段做聚合")
    collapsed = list(ipaddress.collapse_addresses(networks))
    saved = len(networks) - len(collapsed)
    return {
        "command": "supernet", "offline": True,
        "version": "IPv%d" % networks[0].version,
        "cidr_note": "CIDR 斜线记法取代传统 A/B/C 分类；超网合并把连续子网聚合为更短前缀，减小路由表规模",
        "input_count": len(networks),
        "aggregated_count": len(collapsed),
        "saved_entries": saved,
        "compression_pct": round(saved * 100.0 / len(networks), 1),
        "aggregated": [
            {"cidr": str(n), "network_address": str(n.network_address),
             "broadcast_address": str(n.broadcast_address) if n.version == 4 else None}
            for n in collapsed
        ],
    }


def _parse_requirements(text: str) -> list:
    out = []
    for idx, part in enumerate(text.split(","), 1):
        part = part.strip()
        if not part:
            continue
        name, sep, count = part.partition(":")
        if not sep:
            name, count = "子网%d" % idx, name
        if not count.isdigit() or int(count) < 1:
            raise CalcError("VLSM 需求格式错误：%s（示例：A:50,B:20,C:10）" % part)
        out.append((name.strip() or "子网%d" % idx, int(count)))
    if not out:
        raise CalcError("VLSM 需求不能为空")
    return out


def cmd_vlsm(args) -> dict:
    _, parent, _ = _network(args.network, args.mask, None)
    if parent.version != 4:
        raise CalcError("VLSM 主机数规划当前仅支持 IPv4（IPv6 请使用 split --new-prefix）")
    reqs = sorted(_parse_requirements(args.requirements), key=lambda x: -x[1])
    cursor = int(parent.network_address)
    end = int(parent.broadcast_address)
    allocations = []
    for name, hosts in reqs:
        host_bits = 0
        while 2 ** host_bits - 2 < hosts:
            host_bits += 1
        prefix = 32 - host_bits
        size = 2 ** host_bits
        if cursor + size - 1 > end:
            raise CalcError("父网 %s 空间不足，无法为「%s」分配 %d 个主机（需要 /%d，剩余起点 %s）" % (
                parent, name, hosts, prefix, ipaddress.IPv4Address(cursor)))
        net = ipaddress.IPv4Network((cursor, prefix))
        allocations.append({
            "name": name, "required_hosts": hosts, "cidr": str(net),
            "prefix": prefix, "netmask": str(net.netmask),
            "usable_hosts": 2 ** host_bits - 2,
            "usable_range": _usable_range(net),
            "broadcast_address": str(net.broadcast_address),
        })
        cursor += size
    allocated = cursor - int(parent.network_address)
    parent_total = int(parent.broadcast_address) - int(parent.network_address) + 1
    return {
        "command": "vlsm", "offline": True,
        "parent": str(parent), "requirements": reqs,
        "vlsm_note": "VLSM 允许同一父网内不同子网使用不同前缀长度，按需分配以提高 IP 地址利用率",
        "allocations": allocations,
        "allocated_addresses": allocated,
        "parent_total_addresses": parent_total,
        "utilization_pct": round(allocated * 100.0 / parent_total, 2),
        "remaining_addresses": max(0, end - cursor + 1),
    }


def cmd_convert(args) -> dict:
    if args.integer is not None:
        version = args.version
        try:
            addr = ipaddress.ip_address(args.integer)
        except ValueError:
            raise CalcError("整数 %s 不是合法的 IPv%d 地址" % (args.integer, version))
        if addr.version != version:
            raise CalcError("整数 %s 超出 IPv%d 范围" % (args.integer, version))
    else:
        addr = _ip(args.ip)
    return {
        "command": "convert", "offline": True,
        "ip": str(addr), "version": "IPv%d" % addr.version,
        "binary": _bits(addr, addr.version),
        "integer": int(addr),
        "hex": "0x%0*x" % (addr.max_prefixlen // 4, int(addr)),
    }


def render_text(result: dict) -> str:
    cmd = result["command"]
    n = format
    if cmd == "info":
        lines = [
            "IP 地址结构 · alphasun_ip2region · 本地计算，零网络调用",
            "地址：%s（IPv%s · %s 位）" % (result["ip"], result["version"][-1], result["bits"]),
            "二进制：%s" % result["binary"],
            "整数：%s   十六进制：%s" % (n(result["integer"], ","), result["hex"]),
            "类别：%s" % result["address_class"],
        ]
        if result.get("class_default_mask"):
            lines.append("默认掩码：%s（/%s）" % (result["class_default_mask"], result["class_default_prefix"]))
        lines.append("归属范围：%s" % "；".join(result["scopes"]))
        if result.get("special_note"):
            lines.append("特殊说明：%s" % result["special_note"])
        return "\n".join(lines)

    if cmd == "subnet":
        lines = [
            "IP 子网计算 · alphasun_ip2region · 本地计算，零网络调用",
            "输入：%s   掩码：%s（/%s）   通配符：%s" % (
                result["ip"], result["netmask"], result["prefix"], result["wildcard"] or "-"),
            "网络位：%s 位   主机位：%s 位" % (result["prefix"], result["host_bits"]),
        ]
        if result.get("and_operation"):
            a = result["and_operation"]
            lines += ["按位与运算（%s）：" % a["description"],
                      "  IP        %s" % a["ip"],
                      "  MASK      %s" % a["mask"],
                      "  网络地址  %s" % a["network_binary"],
                      "  广播地址  %s" % a["broadcast_binary"]]
        lines += [
            "网络地址：%s" % result["network_address"],
            "广播地址：%s" % (result["broadcast_address"] or "无（IPv6 无广播地址）"),
            "可用地址范围：%s" % result["usable_range"],
            "地址总数：%s   可用主机数：%s（%s）" % (
                n(result["total_addresses"], ","), n(result["usable_hosts"], ","), result["formula"]),
        ]
        for note in result["notes"]:
            lines.append("说明：%s" % note)
        return "\n".join(lines)

    if cmd == "split":
        lines = [
            "子网划分 · alphasun_ip2region · 本地计算，零网络调用",
            "原网络：%s → 新前缀 /%s（借位 %s 位）" % (
                result["network"], result["new_prefix"], result["borrowed_bits"]),
            "子网数：%s   每子网可用主机数：%s" % (
                n(result["subnet_count"], ","), n(result["hosts_per_subnet"], ",")),
            "公式：%s" % result["formula"],
            "",
            "| # | 子网 CIDR | 网络地址 | 广播地址 | 可用范围 |",
            "| ---: | --- | --- | --- | --- |",
        ]
        for i, s in enumerate(result["subnets"], 1):
            lines.append("| %d | %s | %s | %s | %s |" % (
                i, s["cidr"], s["network_address"], s["broadcast_address"] or "-", s["usable_range"]))
        if result["shown"] < result["subnet_count"]:
            lines.append("仅展示前 %d 个子网；使用 --json 获取全量或 --limit 0 显示全部。" % result["shown"])
        return "\n".join(lines)

    if cmd == "same":
        lines = [
            "同网段判断 · alphasun_ip2region · 本地计算，零网络调用",
            "%s 与 %s（掩码 %s，/%s）" % (result["ip1"], result["ip2"], result["netmask"], result["prefix"]),
            "网络地址：%s  vs  %s" % (result["network1"], result["network2"]),
        ]
        if result.get("binary_and"):
            b = result["binary_and"]
            lines += ["按位与过程：",
                      "  IP1       %s" % b["ip1"],
                      "  IP2       %s" % b["ip2"],
                      "  MASK      %s" % b["mask"],
                      "  AND → NET %s" % b["network1"],
                      "  AND → NET %s" % b["network2"]]
        lines.append("结论：%s" % result["forwarding"])
        return "\n".join(lines)

    if cmd == "supernet":
        lines = [
            "超网合并 / 路由聚合 · alphasun_ip2region · 本地计算，零网络调用",
            "输入 %s 个网段 → 聚合为 %s 条（减少 %s 条路由表项，压缩 %.1f%%）" % (
                result["input_count"], result["aggregated_count"], result["saved_entries"],
                result["compression_pct"]),
            "",
            "| # | 聚合后 CIDR | 网络地址 | 广播地址 |",
            "| ---: | --- | --- | --- |",
        ]
        for i, s in enumerate(result["aggregated"], 1):
            lines.append("| %d | %s | %s | %s |" % (
                i, s["cidr"], s["network_address"], s["broadcast_address"] or "-"))
        return "\n".join(lines)

    if cmd == "vlsm":
        lines = [
            "VLSM 可变长子网规划 · alphasun_ip2region · 本地计算，零网络调用",
            "父网：%s   已分配：%s / %s（利用率 %.2f%%）   剩余：%s" % (
                result["parent"], n(result["allocated_addresses"], ","),
                n(result["parent_total_addresses"], ","), result["utilization_pct"],
                n(result["remaining_addresses"], ",")),
            "",
            "| 子网 | 需求主机 | 分配 CIDR | 掩码 | 可用主机 | 可用范围 |",
            "| --- | ---: | --- | --- | ---: | --- |",
        ]
        for a in result["allocations"]:
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                a["name"], a["required_hosts"], a["cidr"], a["netmask"],
                a["usable_hosts"], a["usable_range"]))
        return "\n".join(lines)

    if cmd == "convert":
        return "\n".join([
            "进制转换 · alphasun_ip2region · 本地计算，零网络调用",
            "点分十进制：%s" % result["ip"],
            "二进制：%s" % result["binary"],
            "整数：%s   十六进制：%s" % (n(result["integer"], ","), result["hex"]),
        ])
    return ""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="ip_calc.py",
        description="alphasun_ip2region 确定性 IP 地址计算引擎（纯标准库，零网络）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例：\n"
            "  python scripts/ip_calc.py info 192.168.1.1\n"
            "  python scripts/ip_calc.py subnet 192.168.1.10/24 --binary\n"
            "  python scripts/ip_calc.py subnet 192.168.1.10 --mask 255.255.255.192 --json\n"
            "  python scripts/ip_calc.py split 192.168.1.0/24 --subnets 4\n"
            "  python scripts/ip_calc.py split 10.0.0.0/16 --hosts-per-subnet 50\n"
            "  python scripts/ip_calc.py same 192.168.1.10 192.168.1.200 255.255.255.0\n"
            "  python scripts/ip_calc.py supernet 192.168.0.0/24 192.168.1.0/24 192.168.2.0/24\n"
            "  python scripts/ip_calc.py vlsm 192.168.10.0/24 --requirements A:50,B:20,C:10\n"
            "  python scripts/ip_calc.py convert 192.168.1.1\n"
        ),
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON")
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="地址结构、二进制、分类、公私有与特殊地址判定")
    p_info.add_argument("ip")

    p_sub = sub.add_parser("subnet", help="计算网络地址、广播地址、可用范围与主机数")
    p_sub.add_argument("target", help="IP 或 CIDR（如 192.168.1.10/24）")
    p_sub.add_argument("--mask", help="独立点分十进制子网掩码")
    p_sub.add_argument("--prefix", type=int, help="独立前缀长度")
    p_sub.add_argument("--binary", action="store_true", help="展示 IPv4 按位与运算过程")

    p_split = sub.add_parser("split", help="子网划分（借位/子网数/每子网主机数）")
    p_split.add_argument("network", help="父网 CIDR")
    p_split.add_argument("--mask", help="可选点分掩码")
    p_split.add_argument("--new-prefix", type=int, help="目标前缀长度")
    p_split.add_argument("--subnets", type=int, help="目标子网数（2 的幂）")
    p_split.add_argument("--hosts-per-subnet", type=int, help="每子网所需主机数")
    p_split.add_argument("--limit", type=int, default=32, help="文本展示子网条数上限（默认 32，0 全部）")

    p_same = sub.add_parser("same", help="判断两个 IP 是否同一网段")
    p_same.add_argument("ip1")
    p_same.add_argument("ip2")
    p_same.add_argument("mask", help="子网掩码或前缀（如 255.255.255.0 或 24、/24）")

    p_super = sub.add_parser("supernet", help="超网合并 / 路由聚合")
    p_super.add_argument("networks", nargs="+", help="两个及以上 CIDR 或 IP/掩码")

    p_vlsm = sub.add_parser("vlsm", help="按多组主机需求做可变长子网规划")
    p_vlsm.add_argument("network", help="父网 CIDR")
    p_vlsm.add_argument("--mask", help="可选点分掩码")
    p_vlsm.add_argument("--requirements", required=True, help="如 A:50,B:20,C:10 或 50,20,10")

    p_conv = sub.add_parser("convert", help="点分十进制 / 二进制 / 整数 / 十六进制互转")
    p_conv.add_argument("ip", nargs="?", help="IP 地址")
    p_conv.add_argument("--integer", type=int, help="整数转 IP")
    p_conv.add_argument("--version", type=int, choices=(4, 6), default=4, help="整数转 IP 时的版本")

    # 允许 --json 放在子命令前后（与技能其余 CLI 习惯一致），且不覆盖顶层设置
    for p in (p_info, p_sub, p_split, p_same, p_super, p_vlsm, p_conv):
        p.add_argument("--json", action="store_true", dest="as_json",
                       default=argparse.SUPPRESS, help="输出结构化 JSON")

    args = parser.parse_args(argv)
    if not hasattr(args, "as_json"):
        args.as_json = False
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    try:
        handlers = {
            "info": cmd_info, "subnet": cmd_subnet, "split": cmd_split,
            "same": cmd_same, "supernet": cmd_supernet, "vlsm": cmd_vlsm,
            "convert": cmd_convert,
        }
        result = handlers[args.command](args)
    except CalcError as exc:
        if args.as_json:
            _json_dump({"command": args.command, "offline": True, "error": str(exc)})
        else:
            print("计算错误：%s" % exc, file=sys.stderr)
        return 2
    except Exception as exc:
        # 兜底降级：任何未预期异常都给出结构化错误，不抛栈
        msg = "计算失败（已安全降级）：%s" % exc
        if args.as_json:
            _json_dump({"command": args.command, "offline": True, "error": msg})
        else:
            print(msg, file=sys.stderr)
        return 2

    if args.as_json:
        _json_dump(result)
    else:
        print(render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
