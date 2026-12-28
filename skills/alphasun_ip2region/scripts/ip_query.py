#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alphasun_ip2region - IP 归属 + 疑似威胁查询 + 按地区反查 IP 段 CLI。

保证：本文件不导入任何网络模块；IP 字面量、按地区反查均只读本地 xdb 与本地威胁库，零网络。
仅当输入为合法域名时，调用 scripts/dns_resolve.py 做系统 DNS 解析后再查本地库，
并在输出中明确标注「已联网解析」；可用 --no-dns 强制纯离线。
数据：data/ip2region_v4.xdb、data/ip2region_v6.xdb、data/threat_ips.db
引擎：scripts/ip2region_util.py + scripts/ip2region_searcher.py
      （ip2region 官方 Python binding 平铺，纯标准库，随技能落盘）
      + scripts/threat_store.py（本地 SQLite 威胁库读取，零网络）
      + scripts/dns_resolve.py（域名解析，查询侧唯一联网点）
      + scripts/region_reverse.py（按地区反查 IP 段，零网络）
其余联网点仅 scripts/update.py 与 scripts/threat_update.py。
"""
from __future__ import annotations

import sys
sys.dont_write_bytecode = True  # 运行时不生成 __pycache__，保持技能目录干净

import argparse
import hashlib
import ipaddress
import json
import time
import unicodedata
from datetime import datetime
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
SKILL_ROOT = SCRIPTS.parent
DATA = SKILL_ROOT / "data"
sys.path.insert(0, str(SCRIPTS))

import ip2region_util as util            # noqa: E402
import ip2region_searcher as searcher    # noqa: E402
import threat_store                      # noqa: E402
import dns_resolve                       # noqa: E402
import region_reverse                    # noqa: E402

DB_FILES = {
    "IPv4": DATA / "ip2region_v4.xdb",
    "IPv6": DATA / "ip2region_v6.xdb",
}
VERSION_OBJ = {"IPv4": util.IPv4, "IPv6": util.IPv6}
FIELDS = ("country", "province", "city", "isp", "country_code")
VERSION_FILE = DATA / "version.json"
_SEARCHERS = {}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _display_width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _display_width(text))


def get_searcher(version_name: str):
    """载入对应版本的 xdb 到内存，进程内复用，单次查询零磁盘 IO。"""
    if version_name in _SEARCHERS:
        return _SEARCHERS[version_name]
    path = DB_FILES[version_name]
    if not path.is_file():
        raise FileNotFoundError("缺少离线库 %s，请运行 python scripts/update.py" % path.name)
    util.verify_from_file(str(path))
    buffer = util.load_content_from_file(str(path))
    engine = searcher.new_with_buffer(VERSION_OBJ[version_name], buffer)
    _SEARCHERS[version_name] = engine
    return engine


def query_one(raw: str) -> dict:
    """查询单个 IP，返回结构化结果；任何失败都记录为 error，不抛栈。"""
    text = (raw or "").strip()
    rec = {
        "ip": text,
        "version": None,
        "region": "",
        "found": False,
        "country": "",
        "province": "",
        "city": "",
        "isp": "",
        "country_code": "",
        "error": None,
        "elapsed_us": None,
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
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        rec["error"] = "invalid_ip"
        return rec

    version_name = "IPv4" if addr.version == 4 else "IPv6"
    rec["ip"] = str(addr)
    rec["version"] = version_name

    try:
        engine = get_searcher(version_name)
        started = time.perf_counter()
        region = engine.search(rec["ip"])
        rec["elapsed_us"] = round((time.perf_counter() - started) * 1_000_000, 1)
    except Exception as exc:
        rec["error"] = "query_failed: %s" % exc
        return rec

    rec["region"] = region
    rec["found"] = bool(region)
    parts = region.split("|") if region else []
    for i, key in enumerate(FIELDS):
        value = parts[i] if i < len(parts) else ""
        rec[key] = "" if value in ("", "0") else value
    rec.update(threat_store.lookup(rec["ip"]))
    return rec


def _domain_error_record(raw: str, error: str, dns_meta: dict | None = None) -> dict:
    """域名解析失败或禁用的结构化记录，保持字段与 query_one 兼容。"""
    rec = query_one("")  # 复用默认字段骨架，返回 invalid_ip 后覆写
    meta = dns_meta or {}
    rec.update({
        "ip": "",
        "input": (raw or "").strip(),
        "input_type": "domain",
        "error": error,
        "dns_status": meta.get("status", "dns_disabled"),
        "dns_resolved": False,
        "dns_offline": meta.get("offline", True),
        "dns_elapsed_ms": meta.get("elapsed_ms"),
        "dns_method": meta.get("method", "none"),
        "domain": meta.get("domain", (raw or "").strip()),
        "resolved_ips": [],
    })
    return rec


def resolve_inputs(items: list, allow_network: bool = True,
                   dns_timeout: float = dns_resolve.DEFAULT_TIMEOUT,
                   hosts: dict | None = None) -> tuple:
    """解析输入列表：IP 字面量直接查本地库；域名先离线优先解析，再逐 IP 查库。

    离线优先：本地 hosts 映射 > 系统 DNS（getaddrinfo）。
    网络降级：一旦判定网络不可用，后续域名直接短路降级，避免批量超时卡死。
    """
    records, dns_queries = [], []
    hosts = dns_resolve.load_hosts() if hosts is None else hosts
    network_down = False
    for raw in items:
        text = (raw or "").strip()
        if dns_resolve.is_domain(text):
            meta = dns_resolve.resolve_domain(
                text, timeout=dns_timeout, hosts=hosts,
                allow_network=allow_network,
                force_network_error="网络不可用" if network_down else None,
            )
            dns_queries.append(meta)
            if meta.get("network_error"):
                network_down = True
            if meta["status"] != "resolved":
                records.append(_domain_error_record(text, meta["error"] or "dns_error", meta))
                continue
            for ip in meta["ips"]:
                rec = query_one(ip)
                rec.update({
                    "input": text,
                    "input_type": "domain",
                    "domain": text,
                    "resolved_ips": meta["ips"],
                    "dns_status": "resolved",
                    "dns_resolved": True,
                    "dns_offline": meta["offline"],
                    "dns_elapsed_ms": meta["elapsed_ms"],
                    "dns_method": meta["method"],
                })
                records.append(rec)
        else:
            rec = query_one(text)
            rec["input"] = text
            rec["input_type"] = "ip"
            records.append(rec)
    dns_used = any(not q.get("offline", True) for q in dns_queries)
    return records, dns_queries, dns_used


def format_dns_summary(dns_queries: list) -> str:
    """文本输出的 DNS 解析摘要，明确标注离线/联网路径。"""
    any_network = any(not q.get("offline", True) for q in dns_queries)
    title = ("DNS 域名解析（本地 hosts 优先 + 系统解析器，含联网尝试）" if any_network
             else "DNS 域名解析（本地 hosts 映射，零网络调用）")
    lines = [title]
    for q in dns_queries:
        mode = "离线" if q.get("offline", True) else "联网"
        if q["status"] == "resolved":
            lines.append("  %s → %d 个 IP（%s）· %s ms · %s（%s）" % (
                q["domain"], q["ip_count"], ", ".join(q["ips"]),
                q["elapsed_ms"], mode, q["method"]))
        else:
            lines.append("  %s → %s（%s）· %s" % (
                q["domain"], q["status"], q.get("error") or "-", mode))
    return "\n".join(lines)


def count_xdb_segments(path: Path) -> int | None:
    """由 xdb 头部与分段索引区计算收录的 IP 段条目数（只读头部，零联网）。"""
    try:
        header = util.load_header_from_file(str(path))
        version = util.version_from_header(header)
        if version is None or header.endIndexPtr <= header.startIndexPtr:
            return None
        span = header.endIndexPtr - header.startIndexPtr
        if span % version.index_size != 0:
            return None
        return span // version.index_size
    except (OSError, ValueError):
        return None


def collect_stats() -> dict:
    """归属地库与威胁库的分版本数据总数及更新时间（纯本地读取，零联网）。"""
    state = {}
    if VERSION_FILE.is_file():
        try:
            state = json.loads(VERSION_FILE.read_text(encoding="utf-8")).get("databases", {})
        except (ValueError, OSError):
            state = {}
    geo = {}
    for name, path in DB_FILES.items():
        geo[name] = {
            "segment_count": count_xdb_segments(path),
            "updated_at": state.get(name, {}).get("fetched_at"),
        }
    geo["total"] = {
        "segment_count": sum(geo[n]["segment_count"] or 0 for n in ("IPv4", "IPv6")),
    }
    return {
        "geo_database": geo,
        "threat_database": threat_store.stats(),
    }


def _num(value) -> str:
    return format(value, ",") if isinstance(value, int) else "-"


def format_stats(stats: dict) -> str:
    """将分版本统计信息渲染为便于阅读的文本块。"""
    geo = stats["geo_database"]
    thr = stats["threat_database"]
    lines = ["数据库统计（本地离线库）"]
    for name in ("IPv4", "IPv6"):
        lines.append("  IP 归属地库 %s：%s 条 IP 段 · 更新 %s" % (
            name, _num(geo[name]["segment_count"]), geo[name]["updated_at"] or "-"))
    lines.append("  IP 归属地库合计：%s 条" % _num(geo["total"]["segment_count"]))
    for name in ("IPv4", "IPv6"):
        d = thr[name]
        lines.append("  IP 威胁库 %s：%s 条（精确 IP %s / CIDR 区间 %s）· 更新 %s" % (
            name, _num(d["total_entries"]), _num(d["ip_count"]),
            _num(d["range_count"]), d["updated_at"] or "-"))
    lines.append("  IP 威胁库合计：%s 条（精确 IP %s / CIDR 区间 %s）" % (
        _num(thr["total"]["total_entries"]), _num(thr["total"]["ip_count"]),
        _num(thr["total"]["range_count"])))
    return "\n".join(lines)


def build_info() -> dict:
    """本地库状态快照，纯本地读取，不联网。"""
    state = {}
    if VERSION_FILE.is_file():
        try:
            state = json.loads(VERSION_FILE.read_text(encoding="utf-8")).get("databases", {})
        except (ValueError, OSError):
            state = {}
    info = {
        "skill": "alphasun_ip2region",
        "offline": True,
        "engine": "scripts/ip2region_util.py + ip2region_searcher.py (官方 binding，纯标准库) + scripts/threat_store.py (本地威胁库) + scripts/dns_resolve.py (域名解析) + scripts/region_reverse.py (按地区反查)",
        "region_reverse": {
            "enabled": True,
            "offline": True,
            "fields": list(region_reverse.REGION_FIELDS),
        },
        "dns": {
            "enabled": True,
            "ip_literals_offline": True,
            "local_hosts_first": True,
            "hosts_file": dns_resolve.HOSTS_FILE.name,
            "hosts_entries": len(dns_resolve.load_hosts()),
            "network_method": "system_getaddrinfo",
            "default_timeout_s": dns_resolve.DEFAULT_TIMEOUT,
        },
        "checked_at": _now(),
        "databases": {},
        "threat_database": threat_store.info(),
        "database_stats": collect_stats(),
    }
    for name, path in DB_FILES.items():
        item = {"file": path.name, "exists": path.is_file(),
                "segment_count": info["database_stats"]["geo_database"][name]["segment_count"]}
        if item["exists"]:
            stat = path.stat()
            item["size_bytes"] = stat.st_size
            item["sha256"] = _sha256(path)
            item["modified_at"] = datetime.fromtimestamp(stat.st_mtime).astimezone().isoformat(timespec="seconds")
            try:
                header = util.load_header_from_file(str(path))
                item["xdb_structure"] = header.version
                item["xdb_created_at_unix"] = header.createdAt
                item["xdb_ip_version"] = header.ipVersion
                util.verify_from_file(str(path))
                item["verified"] = True
            except Exception as exc:
                item["verified"] = False
                item["verify_error"] = str(exc)
        meta = state.get(name, {})
        item["etag"] = meta.get("etag")
        item["fetched_at"] = meta.get("fetched_at")
        info["databases"][name] = item
    return info


def collect_inputs(args) -> list:
    items = list(args.ips or [])
    if args.file:
        path = Path(args.file)
        if not path.is_file():
            raise FileNotFoundError("输入文件不存在: %s" % path)
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            item = raw.split("#", 1)[0].strip()
            if item:
                items.append(item)
    if args.stdin:
        for raw in sys.stdin.read().splitlines():
            item = raw.split("#", 1)[0].strip()
            if item:
                items.append(item)
    return items


def render_table(records: list) -> str:
    has_domain = any(rec.get("input_type") == "domain" for rec in records)
    headers = (("输入",) if has_domain else ()) + (
        "IP", "版本", "归属地（原始 region）", "疑似威胁说明", "结果")
    rows = []
    for rec in records:
        if rec["error"]:
            status, region = "错误 " + rec["error"], "-"
        elif not rec["found"]:
            status, region = "未命中", "-"
        else:
            status, region = "命中", rec["region"]
        if rec.get("threat_suspected"):
            threat = "%s · %s" % (
                rec["threat_suspected_label"],
                "、".join(threat_store.SOURCES.get(s, {}).get("name", s)
                         for s in rec["threat_sources"]),
            )
        else:
            threat = "-"
        row = (rec.get("input") or rec["ip"],) if has_domain else ()
        rows.append(row + (rec["ip"] or "-", rec["version"] or "-", region, threat, status))
    widths = [
        max(_display_width(str(row[i])) for row in [headers] + rows)
        for i in range(len(headers))
    ]
    border = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def line(row):
        return "| " + " | ".join(_pad(str(row[i]), widths[i]) for i in range(len(headers))) + " |"

    out = [border, line(headers), border]
    out.extend(line(row) for row in rows)
    out.append(border)
    return "\n".join(out)


def _json_dump(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _print_info(info: dict) -> None:
    print("离线 IP 库状态 · alphasun_ip2region · %s" % info["checked_at"])
    print("引擎：%s" % info["engine"])
    d = info.get("dns", {})
    print("联网需求：IP 字面量零网络；域名先查本地 hosts（%s，%s 条），未命中再用系统 DNS（%s）" % (
        d.get("hosts_file", "-"), d.get("hosts_entries", 0), d.get("network_method", "-")))
    for name, item in info["databases"].items():
        print("  [%s] %s" % (name, item["file"]))
        print("    存在=%s  大小=%s  IP段条目=%s  完整性校验=%s" % (
            item["exists"], item.get("size_bytes", "-"),
            _num(item.get("segment_count")), item.get("verified", "-")))
        print("    xdb结构=%s  头部IP版本=%s" % (
            item.get("xdb_structure", "-"), item.get("xdb_ip_version", "-")))
        print("    ETag=%s" % (item.get("etag") or "-"))
        print("    获取时间=%s" % (item.get("fetched_at") or "-"))
        if item.get("verify_error"):
            print("    校验错误：%s" % item["verify_error"])
    t = info["threat_database"]
    print("  [威胁库] %s" % t["file"])
    print("    存在=%s  大小=%s  完整性校验=%s  IP条目=%s  CIDR区间=%s" % (
        t["exists"], t.get("size_bytes", "-"), t.get("verified", "-"),
        t.get("ip_count", "-"), t.get("range_count", "-")))
    print("    更新时间=%s" % (t.get("updated_at") or "-"))
    if t["sources"]:
        print("    情报源：%s" % "、".join(
            "%s(%s)" % (threat_store.SOURCES.get(k, {}).get("name", k), v.get("ip_count", 0))
            for k, v in sorted(t["sources"].items())))
    print()
    print(format_stats(info["database_stats"]))


def run_region_reverse(args) -> int:
    """按国家/省/市/运营商反查 IP 段（纯本地 xdb 只读扫描，零网络）。"""
    versions = ("IPv4", "IPv6") if args.ip_version == "all" else (args.ip_version,)
    try:
        result = region_reverse.reverse(
            args.region, versions=versions, merge=args.merge, isp=args.isp)
        if args.export:
            result["exported_to"] = region_reverse.export_file(result["results"], args.export)
    except (ValueError, OSError) as exc:
        print("反查失败：%s" % exc, file=sys.stderr)
        return 2

    rows = result["results"]
    stats = collect_stats()
    if args.as_json:
        payload = dict(result)
        payload["results"] = region_reverse.public_rows(rows)
        payload["database_stats"] = stats
        _json_dump(payload)
    else:
        print("按地区反查 IP 段 · alphasun_ip2region · 本地 xdb，零网络调用")
        print("条件：%s%s" % (args.region, (" · 运营商=%s" % args.isp) if args.isp else ""))
        print("共 %d 个 IP 段：IPv4 %d · IPv6 %d%s" % (
            result["count"], result["by_version"].get("IPv4", 0),
            result["by_version"].get("IPv6", 0),
            "（已合并相邻同归属段）" if args.merge else ""))
        limit = len(rows) if args.limit <= 0 else args.limit
        if rows:
            print()
            print(region_reverse.render_table(rows[:limit]))
        if limit < len(rows):
            print("仅展示前 %d 条；使用 --json 获取全量，或 --export <路径.csv/.md> 导出完整清单。" % limit)
        if result.get("exported_to"):
            print("完整清单已导出：%s" % result["exported_to"])
        print()
        print(format_stats(stats))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="ip_query.py",
        description="alphasun_ip2region IP 归属与疑似威胁查询、按地区反查 IP 段（IP 零网络；域名离线优先解析）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例（从技能根目录执行）：\n"
            "  python scripts/ip_query.py 1.2.3.4 240e:3b7:3272:d8d0:db09:c067:8d59:539e\n"
            "  python scripts/ip_query.py 163.com www.163.com\n"
            "  python scripts/ip_query.py 163.com --no-dns        # 仅用本地 hosts，未命中则降级\n"
            "  python scripts/ip_query.py --file ips.txt --json\n"
            "  cat ips.txt | python scripts/ip_query.py --stdin\n"
            "  python scripts/ip_query.py --region 中国/广东省/湛江市 --export city_ips.csv\n"
            "  python scripts/ip_query.py --region 中国|广东省|湛江市 --json\n"
            "  python scripts/ip_query.py --info\n"
        ),
    )
    parser.add_argument("ips", nargs="*", help="一个或多个 IP 地址或域名")
    parser.add_argument("--file", help="从文件读取，每行一个 IP 或域名，支持 # 注释")
    parser.add_argument("--stdin", action="store_true", help="从标准输入读取")
    parser.add_argument("--no-dns", action="store_true",
                        help="禁用联网 DNS（仍使用本地 hosts.txt；未命中返回 dns_disabled）")
    parser.add_argument("--dns-timeout", type=float, default=dns_resolve.DEFAULT_TIMEOUT,
                        help="单次系统 DNS 解析超时秒数（默认 %.1f）" % dns_resolve.DEFAULT_TIMEOUT)
    parser.add_argument("--region", help="按地区反查 IP 段：国家/省份/城市/运营商，支持 | 或空格分隔")
    parser.add_argument("--ip-version", choices=("all", "IPv4", "IPv6"), default="all",
                        help="反查限定 IP 版本（默认 all）")
    parser.add_argument("--isp", help="反查附加运营商精确过滤")
    parser.add_argument("--merge", action="store_true", help="反查时合并相邻且归属一致的 IP 段")
    parser.add_argument("--limit", type=int, default=region_reverse.DEFAULT_TEXT_LIMIT,
                        help="反查文本表格展示条数上限（默认 %d，0 表示全部）" % region_reverse.DEFAULT_TEXT_LIMIT)
    parser.add_argument("--export", help="反查完整清单导出到 .csv 或 .md 文件")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON")
    parser.add_argument("--info", action="store_true", help="查看本地离线库状态（不联网）")
    args = parser.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    if args.info:
        info = build_info()
        if args.as_json:
            _json_dump(info)
        else:
            _print_info(info)
        return 0 if all(v["exists"] and v.get("verified") for v in info["databases"].values()) else 1

    if args.region is not None:
        return run_region_reverse(args)

    try:
        items = collect_inputs(args)
    except (OSError, ValueError) as exc:
        print("输入错误：%s" % exc, file=sys.stderr)
        return 2
    if not items:
        parser.print_help()
        return 2

    records, dns_queries, dns_used = resolve_inputs(
        items, allow_network=not args.no_dns, dns_timeout=args.dns_timeout)
    errors = sum(1 for rec in records if rec["error"])
    hits = sum(1 for rec in records if rec["found"])
    threat_hits = sum(1 for rec in records if rec.get("threat_suspected"))
    stats = collect_stats()

    if args.as_json:
        _json_dump({
            "schema_version": 1,
            "skill": "alphasun_ip2region",
            "offline": not dns_used,
            "dns_used": dns_used,
            "count": len(records),
            "hits": hits,
            "threat_hits": threat_hits,
            "errors": errors,
            "results": records,
            "dns_queries": dns_queries,
            "database_stats": stats,
        })
    else:
        print("IP 归属 + 疑似威胁查询 · alphasun_ip2region · %s" % (
            "本地库（已联网解析域名）" if dns_used else "本地库，零网络调用"))
        print(render_table(records))
        print("共 %d 条：归属命中 %d · 未命中 %d · 疑似威胁 %d · 错误 %d"
              % (len(records), hits, len(records) - hits - errors, threat_hits, errors))
        if dns_queries:
            print()
            print(format_dns_summary(dns_queries))
        print()
        print(format_stats(stats))
    return 0 if errors == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
