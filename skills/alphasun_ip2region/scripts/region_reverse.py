#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alphasun_ip2region - 按地区反查 IP 段（纯本地 xdb 只读扫描，零网络）。

依据 xdb 分段索引结构：每条索引记录「起始 IP + 数据指针」，相邻下一条的起始 IP - 1
即为本段结束 IP。逐段读取 region 并按国家 / 省份 / 城市 / 运营商过滤，
不发起任何网络请求，不修改任何数据文件。

可作为独立 CLI 运行，也可由 scripts/ip_query.py --region 调用。
"""
from __future__ import annotations

import sys
sys.dont_write_bytecode = True  # 运行时不生成 __pycache__，保持技能目录干净

import argparse
import csv
import ipaddress
import json
import time
import unicodedata
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
SKILL_ROOT = SCRIPTS.parent
DATA = SKILL_ROOT / "data"
sys.path.insert(0, str(SCRIPTS))

import ip2region_util as util  # noqa: E402

REGION_FIELDS = ("country", "province", "city", "isp")
DB_FILES = {
    "IPv4": DATA / "ip2region_v4.xdb",
    "IPv6": DATA / "ip2region_v6.xdb",
}
VERSION_OBJ = {"IPv4": util.IPv4, "IPv6": util.IPv6}
ADDR_CLS = {"IPv4": ipaddress.IPv4Address, "IPv6": ipaddress.IPv6Address}
MAX_INT = {"IPv4": (1 << 32) - 1, "IPv6": (1 << 128) - 1}
DEFAULT_TEXT_LIMIT = 20


def parse_region_query(text: str) -> dict:
    """归一化地区条件。

    支持 `中国|广东省|湛江市`、`中国/广东省/湛江市`、`中国 广东省 湛江市`，
    按 国家 → 省份 → 城市 → 运营商 层级顺序赋值；单个关键词时在任意字段精确匹配。
    """
    raw = (text or "").strip()
    if not raw:
        raise ValueError("地区条件不能为空")
    parts = [p.strip() for p in raw.replace("/", "|").replace(" ", "|").replace("　", "|").split("|")]
    parts = [p for p in parts if p and p != "0"]
    if not parts:
        raise ValueError("地区条件不能为空")
    if len(parts) > len(REGION_FIELDS):
        raise ValueError("最多支持 %d 级条件：%s" % (
            len(REGION_FIELDS), " / ".join(REGION_FIELDS)))
    if len(parts) == 1:
        return {"keyword": parts[0]}
    return {REGION_FIELDS[i]: parts[i] for i in range(len(parts))}


def _norm(value: str) -> str:
    return "" if value in ("", "0") else value


def _region_parts(region: str) -> list:
    parts = region.split("|") if region else []
    return [_norm(parts[i] if i < len(parts) else "") for i in range(len(REGION_FIELDS) + 1)]


def matches(parts: list, cond: dict) -> bool:
    """判断归一化后的 [country, province, city, isp, country_code] 是否满足条件。"""
    if "keyword" in cond:
        return any(parts[i] == cond["keyword"] for i in range(len(REGION_FIELDS)))
    for field, value in cond.items():
        if parts[REGION_FIELDS.index(field)] != value:
            return False
    return True


def scan_version(version_name: str, cond: dict, merge: bool = False,
                 isp: str | None = None) -> list:
    """扫描单个 xdb 分段索引，返回匹配的 IP 段列表（零网络）。"""
    path = DB_FILES[version_name]
    if not path.is_file():
        raise FileNotFoundError("缺少离线库 %s，请运行 python scripts/update.py" % path.name)
    util.verify_from_file(str(path))
    buffer = util.load_content_from_file(str(path))
    header = util.load_header_from_file(str(path))
    ver = util.version_from_header(header)
    span = header.endIndexPtr - header.startIndexPtr
    if ver is None or span <= 0 or span % ver.index_size:
        raise ValueError("xdb 索引区损坏：%s" % path.name)
    count = span // ver.index_size
    cls = ADDR_CLS[version_name]
    is_reversed = (version_name == "IPv4")

    starts = []
    for i in range(count):
        off = header.startIndexPtr + i * ver.index_size
        raw = buffer[off:off + ver.byte_num]
        starts.append(int.from_bytes(raw[::-1] if is_reversed else raw, "big"))

    rows = []
    for i in range(count):
        off = header.startIndexPtr + i * ver.index_size
        buff = buffer[off:off + ver.index_size]
        d_len = util.le_get_uint16(buff, ver.byte_num * 2)
        d_ptr = util.le_get_uint32(buff, ver.byte_num * 2 + 2)
        region = buffer[d_ptr:d_ptr + d_len].decode("utf-8", "replace")
        parts = _region_parts(region)
        if not matches(parts, cond):
            continue
        if isp and parts[3] != isp:
            continue
        start_int = starts[i]
        end_int = (starts[i + 1] - 1) if i + 1 < count else MAX_INT[version_name]
        rows.append({
            "version": version_name,
            "start_int": start_int,
            "end_int": end_int,
            "start_ip": str(cls(start_int)),
            "end_ip": str(cls(end_int)),
            "address_count": end_int - start_int + 1,
            "country": parts[0],
            "province": parts[1],
            "city": parts[2],
            "isp": parts[3],
            "country_code": parts[4],
            "region": region,
        })

    if merge and rows:
        merged = [rows[0]]
        for row in rows[1:]:
            prev = merged[-1]
            if (prev["region"] == row["region"]
                    and prev["end_int"] + 1 == row["start_int"]):
                prev["end_int"] = row["end_int"]
                prev["end_ip"] = row["end_ip"]
                prev["address_count"] += row["address_count"]
            else:
                merged.append(row)
        rows = merged
    return rows


def reverse(region: str, versions: tuple = ("IPv4", "IPv6"),
            merge: bool = False, isp: str | None = None) -> dict:
    """按地区反查 IP 段，返回结构化结果（纯本地，零网络）。"""
    cond = parse_region_query(region)
    started = time.perf_counter()
    rows = []
    by_version = {}
    for name in versions:
        part = scan_version(name, cond, merge=merge, isp=isp)
        by_version[name] = len(part)
        rows.extend(part)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    return {
        "mode": "region_reverse",
        "offline": True,
        "query": region,
        "filter": cond,
        "isp_filter": isp,
        "merged": merge,
        "count": len(rows),
        "by_version": by_version,
        "elapsed_ms": elapsed_ms,
        "results": rows,
    }


def _display_width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _display_width(text))


def render_table(rows: list) -> str:
    """渲染反查结果表格（与正向查询保持一致的边框风格）。"""
    headers = ("#", "版本", "起始 IP", "结束 IP", "地址数", "运营商")
    body = [
        (str(i), r["version"], r["start_ip"], r["end_ip"],
         format(r["address_count"], ","), r["isp"] or "-")
        for i, r in enumerate(rows, 1)
    ]
    widths = [
        max(_display_width(str(row[i])) for row in [headers] + (body or [headers]))
        for i in range(len(headers))
    ]
    border = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def line(row):
        return "| " + " | ".join(_pad(str(row[i]), widths[i]) for i in range(len(headers))) + " |"

    out = [border, line(headers), border]
    out.extend(line(row) for row in body)
    out.append(border)
    return "\n".join(out)


def export_file(rows: list, path: Path) -> str:
    """导出完整清单，按扩展名选择 CSV（UTF-8 BOM）或 Markdown。"""
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".csv":
        fields = ("version", "start_ip", "end_ip", "address_count",
                  "country", "province", "city", "isp", "country_code", "region")
        with path.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
    elif suffix in (".md", ".markdown"):
        v4 = [r for r in rows if r["version"] == "IPv4"]
        v6 = [r for r in rows if r["version"] == "IPv6"]
        lines = [
            "# 按地区反查 IP 段清单", "",
            "共 %d 个 IP 段（IPv4 %d / IPv6 %d），来源：本地离线 xdb，零网络只读扫描。" % (
                len(rows), len(v4), len(v6)), "",
        ]
        for title, sub in (("IPv4", v4), ("IPv6", v6)):
            lines += ["## %s（%d 段）" % (title, len(sub)), "",
                      "| # | 起始 IP | 结束 IP | 地址数 | 运营商 |",
                      "| ---: | --- | --- | ---: | --- |"]
            for i, r in enumerate(sub, 1):
                lines.append("| %d | %s | %s | %s | %s |" % (
                    i, r["start_ip"], r["end_ip"],
                    format(r["address_count"], ","), r["isp"] or "-"))
            lines.append("")
        lines += ["> 口径：xdb 分段索引，结束 IP 取下一段起始 IP - 1；"
                  "IPv6 的「地址数」为区间逻辑长度，不代表实际分配规模。"]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    else:
        raise ValueError("导出格式仅支持 .csv 或 .md：%s" % path)
    return str(path)


def public_rows(rows: list) -> list:
    """去除内部排序键，供 JSON 输出。"""
    return [{k: v for k, v in r.items() if k not in ("start_int", "end_int")} for r in rows]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="region_reverse.py",
        description="alphasun_ip2region 按地区反查 IP 段（纯本地 xdb 只读扫描，零网络）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例：\n"
            "  python scripts/region_reverse.py --region 中国/广东省/湛江市\n"
            "  python scripts/region_reverse.py --region 中国|广东省|湛江市 --version IPv4 --json\n"
            "  python scripts/region_reverse.py --region 湛江市 --export city_ips.csv\n"
        ),
    )
    parser.add_argument("--region", required=True,
                        help="地区条件：国家/省份/城市/运营商，支持 | 或空格分隔，也可单关键词")
    parser.add_argument("--version", choices=("all", "IPv4", "IPv6"), default="all",
                        help="限定 IP 版本（默认 all）")
    parser.add_argument("--isp", help="附加运营商精确过滤")
    parser.add_argument("--merge", action="store_true", help="合并相邻且归属一致的 IP 段")
    parser.add_argument("--limit", type=int, default=DEFAULT_TEXT_LIMIT,
                        help="文本表格展示条数上限（默认 %d，0 表示显示全部）" % DEFAULT_TEXT_LIMIT)
    parser.add_argument("--export", help="导出完整清单到 .csv 或 .md 文件")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON")
    args = parser.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    versions = ("IPv4", "IPv6") if args.version == "all" else (args.version,)
    try:
        result = reverse(args.region, versions=versions, merge=args.merge, isp=args.isp)
        if args.export:
            result["exported_to"] = export_file(result["results"], args.export)
    except (ValueError, OSError) as exc:
        print("反查失败：%s" % exc, file=sys.stderr)
        return 2

    rows = result["results"]
    if args.as_json:
        import ip_query
        payload = dict(result)
        payload["results"] = public_rows(rows)
        payload["database_stats"] = ip_query.collect_stats()
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print("按地区反查 IP 段 · alphasun_ip2region · 本地 xdb，零网络调用")
        print("条件：%s%s" % (args.region, (" · 运营商=%s" % args.isp) if args.isp else ""))
        print("共 %d 个 IP 段：IPv4 %d · IPv6 %d%s" % (
            result["count"], result["by_version"].get("IPv4", 0),
            result["by_version"].get("IPv6", 0),
            "（已合并相邻同归属段）" if args.merge else ""))
        limit = max(len(rows), 0) if args.limit <= 0 else args.limit
        if rows:
            print()
            print(render_table(rows[:limit]))
        if limit < len(rows):
            print("仅展示前 %d 条；使用 --json 获取全量，或 --export <路径.csv/.md> 导出完整清单。" % limit)
        if result.get("exported_to"):
            print("完整清单已导出：%s" % result["exported_to"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
