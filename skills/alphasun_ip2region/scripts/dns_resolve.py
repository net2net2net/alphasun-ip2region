#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alphasun_ip2region DNS 域名解析模块（纯标准库，查询侧唯一联网点）。

设计边界（离线优先 + 网络降级）：
- 域名解析先查本地 data/hosts.txt 静态映射（零网络）；
- 仅本地映射未命中时才调用系统解析器 socket.getaddrinfo（A/AAAA 双栈）；
- --no-dns 或无网络时仅使用本地映射，未命中安全降级为 dns_error / dns_disabled；
- IP 字面量不经过本模块，归属与威胁查询路径始终零网络；
- 本模块是查询侧唯一导入 socket 的文件，便于静态自检与审计。
"""
from __future__ import annotations

import ipaddress
import re
import socket
import time
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
DATA = SCRIPTS.parent / "data"
HOSTS_FILE = DATA / "hosts.txt"
DEFAULT_TIMEOUT = 3.0
MAX_DOMAIN_LEN = 253
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)


def is_domain(text: str) -> bool:
    """判定输入是否为合法域名（FQDN，至少两级标签）。

    排除 IPv4 / IPv6 / CIDR / host:port / URL / 全数字点分串 / 单标签主机名，
    避免把非法 IP 误当域名触发 DNS 请求。支持 IDN 中文域名（IDNA 编码校验）。
    """
    s = (text or "").strip()
    if s.endswith("."):
        s = s[:-1]
    if not s or len(s) > MAX_DOMAIN_LEN:
        return False
    if any(ch.isspace() for ch in s):
        return False
    if any(ch in s for ch in (":", "/", "\\", "?", "#", "@", "[", "]")):
        return False
    labels = s.split(".")
    if len(labels) < 2:
        return False
    if all(label.isdigit() for label in labels):
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        try:
            ascii_label = label.encode("idna").decode("ascii")
        except UnicodeError:
            return False
        if not LABEL_RE.match(ascii_label):
            return False
    return True


def load_hosts(path: Path | None = None) -> dict:
    """读取可选本地 hosts 映射（兼容 /etc/hosts 格式：IP 域名 [别名...]）。"""
    target = HOSTS_FILE if path is None else Path(path)
    mapping = {}
    if not target.is_file():
        return mapping
    try:
        for raw in target.read_text(encoding="utf-8-sig").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            try:
                ip = str(ipaddress.ip_address(parts[0]))
            except ValueError:
                continue
            for host in parts[1:]:
                key = host.rstrip(".").lower()
                if key and key not in mapping:
                    mapping[key] = ip
    except (OSError, UnicodeError):
        return {}
    return mapping


def _classify_error(exc: Exception) -> tuple[str, bool]:
    """区分网络不可用与域名不存在；network_error 用于触发后续请求短路降级。"""
    if isinstance(exc, socket.gaierror):
        code = exc.errno
        if code in (socket.EAI_AGAIN, socket.EAI_SYSTEM, socket.EAI_FAIL):
            return "dns_error: 网络不可用或解析超时（%s）" % (exc.strerror or code), True
        if code == socket.EAI_NONAME:
            return "dns_error: 域名不存在（%s）" % (exc.strerror or code), False
        return "dns_error: %s" % (exc.strerror or exc), False
    if isinstance(exc, (TimeoutError, OSError)):
        return "dns_error: 网络不可用（%s）" % exc, True
    return "dns_error: %s" % exc, False


def resolve_domain(domain: str, timeout: float = DEFAULT_TIMEOUT,
                   hosts: dict | None = None, allow_network: bool = True,
                   force_network_error: str | None = None) -> dict:
    """解析域名：本地 hosts 优先，未命中再按需联网。

    返回字段：domain / status / ips / ip_count / elapsed_ms / method /
              offline / network_error / error。
    """
    host = (domain or "").strip().rstrip(".")
    started = time.perf_counter()
    out = {
        "domain": host,
        "status": "dns_error",
        "ips": [],
        "ip_count": 0,
        "elapsed_ms": None,
        "method": "none",
        "offline": True,
        "network_error": False,
        "error": None,
    }
    if not host:
        out["error"] = "empty_domain"
        out["elapsed_ms"] = 0.0
        return out

    # 1) 离线优先：本地 hosts 映射，全程零网络
    table = load_hosts() if hosts is None else hosts
    local_ip = table.get(host.lower())
    if local_ip:
        out.update({
            "status": "resolved",
            "ips": [local_ip],
            "ip_count": 1,
            "method": "local_hosts",
        })
        out["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
        return out

    # 2) 网络被禁用或已判定网络不可用：快速降级，不发起 DNS 请求
    if not allow_network:
        out["status"] = "dns_disabled"
        out["error"] = "已通过 --no-dns 禁用联网 DNS，本地 hosts 未命中"
        out["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
        return out
    if force_network_error:
        out.update({
            "error": "dns_error: 网络不可用，已跳过后续 DNS 请求（%s）" % force_network_error,
            "network_error": True,
        })
        out["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
        return out

    # 3) 系统解析器（getaddrinfo，A/AAAA 双栈）
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        out["error"] = "invalid_domain: %s" % exc
        out["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
        return out

    original_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        records = socket.getaddrinfo(ascii_host, None, type=socket.SOCK_STREAM)
        v4, v6 = [], []
        for item in records:
            addr = item[4][0]
            if ":" in addr:
                if addr not in v6:
                    v6.append(addr)
            else:
                if addr not in v4:
                    v4.append(addr)
        ips = v4 + v6
        out.update({
            "ips": ips,
            "ip_count": len(ips),
            "status": "resolved" if ips else "dns_error",
            "method": "system_getaddrinfo",
            "offline": False,
        })
        if not ips:
            out["error"] = "dns_error: 无 A/AAAA 地址记录"
    except Exception as exc:
        msg, net_err = _classify_error(exc)
        out.update({"error": msg, "network_error": net_err, "offline": False})
    finally:
        socket.setdefaulttimeout(original_timeout)
        out["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
    return out
