#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alphasun_ip2region 威胁库本地读取引擎（纯标准库，零网络调用）。

数据：data/threat_ips.db（SQLite，由 scripts/threat_update.py 生成并原子替换）。
本模块只做本地只读查询，不导入任何网络模块；威胁库缺失或损坏时安全降级为「未命中」。
"""
from __future__ import annotations

import ipaddress
import json
import sqlite3
from datetime import datetime
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
DATA = SCRIPTS.parent / "data"
THREAT_DB = DATA / "threat_ips.db"
THREAT_VERSION = DATA / "threat_version.json"

CATEGORY_LABELS = {
    "attack": "攻击源",
    "compromised": "失陷主机",
    "malicious": "恶意活动地址",
    "botnet_c2": "僵尸网络控制端",
    "scam_phishing": "钓鱼/诈骗关联地址",
    "aggregated": "多源黑名单命中地址",
    "proxy": "匿名代理出口",
    "custom": "本地自定义情报地址",
}

SOURCES = {
    "blocklist_de": {
        "name": "Blocklist.de",
        "url": "https://lists.blocklist.de/lists/all.txt",
        "category": "attack",
        "license": "free for use",
        "note": "Fail2Ban 上报的攻击源（暴力破解、扫描、垃圾机器人等）",
    },
    "et_compromised": {
        "name": "ET Compromised",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "category": "compromised",
        "license": "Proofpoint ET Open 免费规则集",
        "note": "疑似被感染或受控的失陷主机",
    },
    "threatview_high": {
        "name": "ThreatView 高可信",
        "url": "https://threatview.io/Downloads/IP-High-Confidence-Feed.txt",
        "category": "malicious",
        "license": "社区免费源（best-effort，未声明再分发许可）",
        "note": "恶意 IP 高可信清单（24 小时同步）",
    },
    "ipsum": {
        "name": "IPsum",
        "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        "category": "aggregated",
        "license": "Unlicense（公共领域）",
        "note": "30+ 公开黑名单聚合，仅收录命中 ≥4 个名单的地址",
    },
    "binary_defense": {
        "name": "Binary Defense ATIF",
        "url": "https://www.binarydefense.com/banlist.txt",
        "category": "malicious",
        "license": "public use only（不得商业转售）",
        "note": "公开威胁情报与封禁清单",
    },
    "feodo_c2": {
        "name": "Feodo Tracker",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "category": "botnet_c2",
        "license": "abuse.ch 免费公开清单",
        "note": "僵尸网络 C2 控制端；超过 30 天未更新将自动剔除",
    },
    "local_custom": {
        "name": "本地自定义情报",
        "url": "data/custom_scam_ips.txt",
        "category": "scam_phishing",
        "license": "用户本地维护",
        "note": "可选：手工或内部渠道维护的电诈/钓鱼/自定义 IP 清单（每行一个 IP 或 CIDR，# 为注释）",
    },
}

CJK_PRIORITY = ("botnet_c2", "scam_phishing", "compromised", "malicious",
                "attack", "aggregated", "proxy", "custom")


def empty_result() -> dict:
    return {
        "threat_hit": False,
        "threat_suspected": False,
        "threat_suspected_label": "",
        "threat_categories": [],
        "threat_sources": [],
        "threat_source_count": 0,
        "threat_score": 0,
        "threat_note": "",
        "threat_last_seen": None,
        "threat_db_updated_at": None,
    }


def _category_order(cats: list) -> list:
    return sorted(set(cats), key=lambda c: CJK_PRIORITY.index(c) if c in CJK_PRIORITY else 99)


def _score(source_count: int, cats: list) -> int:
    """多源命中强度：仅用于提示证据强弱，非权威风险评分。"""
    if source_count <= 0:
        return 0
    high = any(c in ("botnet_c2", "scam_phishing", "compromised", "malicious") for c in cats)
    return min(100, 40 + 20 * (source_count - 1) + (10 if high else 0))


def _connect():
    if not THREAT_DB.is_file():
        return None
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % THREAT_DB.as_posix(), uri=True, timeout=3)
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error:
        return None


def _db_updated_at(conn) -> str | None:
    try:
        row = conn.execute("SELECT value FROM meta WHERE key='updated_at'").fetchone()
        return row["value"] if row else None
    except sqlite3.Error:
        return None


def lookup(raw: str, db_path: Path | None = None) -> dict:
    """查询单个 IP 的威胁命中情况；任何异常均降级返回未命中，不影响归属地查询。"""
    res = empty_result()
    try:
        addr = ipaddress.ip_address((raw or "").strip())
    except ValueError:
        return res

    conn = _connect() if db_path is None else _safe_connect(db_path)
    if conn is None:
        return res
    try:
        res["threat_db_updated_at"] = _db_updated_at(conn)
        blob = addr.packed
        version = addr.version
        cats, sources, last_seen = [], [], []

        row = conn.execute(
            "SELECT categories, sources, last_seen FROM threat_ips WHERE ip_bytes=? AND ip_version=?",
            (blob, version),
        ).fetchone()
        if row:
            cats.extend(json.loads(row["categories"]))
            sources.extend(json.loads(row["sources"]))
            if row["last_seen"]:
                last_seen.append(row["last_seen"])

        for r in conn.execute(
            "SELECT category, source, last_seen FROM threat_ranges "
            "WHERE ip_version=? AND start_ip<=? AND end_ip>=?",
            (version, blob, blob),
        ):
            if r["category"]:
                cats.append(r["category"])
            if r["source"]:
                sources.append(r["source"])
            if r["last_seen"]:
                last_seen.append(r["last_seen"])
    except (sqlite3.Error, ValueError, TypeError):
        return empty_result()
    finally:
        conn.close()

    cats = _category_order(cats)
    sources = sorted(set(sources))
    if not sources:
        return res

    source_names = [SOURCES.get(s, {}).get("name", s) for s in sources]
    label = "疑似" + (" / ".join(CATEGORY_LABELS.get(c, c) for c in cats) if cats else "威胁地址")
    res.update({
        "threat_hit": True,
        "threat_suspected": True,
        "threat_suspected_label": label,
        "threat_categories": cats,
        "threat_sources": sources,
        "threat_source_count": len(sources),
        "threat_score": _score(len(sources), cats),
        "threat_note": "%s（命中 %d 个公开情报源：%s；多源聚合研判参考，非最终定性）" % (
            label, len(source_names), "、".join(source_names),
        ),
        "threat_last_seen": max(last_seen) if last_seen else None,
    })
    return res


def _safe_connect(path: Path):
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % path.as_posix(), uri=True, timeout=3)
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error:
        return None


def info() -> dict:
    """威胁库本地状态快照（零联网），供 --info 使用。"""
    item = {
        "file": THREAT_DB.name,
        "exists": THREAT_DB.is_file(),
        "size_bytes": None,
        "ip_count": None,
        "range_count": None,
        "updated_at": None,
        "sources": {},
        "verified": False,
    }
    if not item["exists"]:
        return item
    try:
        item["size_bytes"] = THREAT_DB.stat().st_size
        conn = _connect()
        if conn is None:
            return item
        try:
            item["ip_count"] = conn.execute("SELECT COUNT(*) FROM threat_ips").fetchone()[0]
            item["range_count"] = conn.execute("SELECT COUNT(*) FROM threat_ranges").fetchone()[0]
            item["updated_at"] = _db_updated_at(conn)
            for row in conn.execute("SELECT key, value FROM meta WHERE key LIKE 'source.%'"):
                item["sources"][row["key"][7:]] = json.loads(row["value"])
            item["verified"] = True
        finally:
            conn.close()
    except (OSError, sqlite3.Error, ValueError):
        item["verified"] = False
    return item


def stats() -> dict:
    """按 IP 版本统计威胁库条目数（零联网）；库不可用时安全降级为空统计。"""
    out = {
        "file": THREAT_DB.name,
        "updated_at": None,
        "available": False,
        "IPv4": {"ip_count": 0, "range_count": 0, "total_entries": 0, "updated_at": None},
        "IPv6": {"ip_count": 0, "range_count": 0, "total_entries": 0, "updated_at": None},
        "total": {"ip_count": 0, "range_count": 0, "total_entries": 0},
    }
    conn = _connect()
    if conn is None:
        return out
    try:
        out["updated_at"] = _db_updated_at(conn)
        for row in conn.execute("SELECT ip_version, COUNT(*) FROM threat_ips GROUP BY ip_version"):
            key = "IPv4" if row[0] == 4 else "IPv6" if row[0] == 6 else None
            if key:
                out[key]["ip_count"] = int(row[1])
        for row in conn.execute("SELECT ip_version, COUNT(*) FROM threat_ranges GROUP BY ip_version"):
            key = "IPv4" if row[0] == 4 else "IPv6" if row[0] == 6 else None
            if key:
                out[key]["range_count"] = int(row[1])
        for key in ("IPv4", "IPv6"):
            out[key]["total_entries"] = out[key]["ip_count"] + out[key]["range_count"]
            out[key]["updated_at"] = out["updated_at"]
        for field in ("ip_count", "range_count", "total_entries"):
            out["total"][field] = out["IPv4"][field] + out["IPv6"][field]
        out["available"] = True
    except sqlite3.Error:
        for key in ("IPv4", "IPv6"):
            out[key] = {"ip_count": 0, "range_count": 0, "total_entries": 0, "updated_at": None}
        out["total"] = {"ip_count": 0, "range_count": 0, "total_entries": 0}
    finally:
        conn.close()
    return out


def integrity_check(db_path: Path) -> tuple[bool, int, int]:
    """写入后校验：SQLite 完整性、表结构与条目数。"""
    conn = _safe_connect(db_path)
    if conn is None:
        return False, 0, 0
    try:
        ok = conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        ip_count = conn.execute("SELECT COUNT(*) FROM threat_ips").fetchone()[0]
        range_count = conn.execute("SELECT COUNT(*) FROM threat_ranges").fetchone()[0]
        return ok and ip_count > 0, ip_count, range_count
    except sqlite3.Error:
        return False, 0, 0
    finally:
        conn.close()
