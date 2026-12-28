#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alphasun_ip2region 威胁情报更新器（每日增量聚合，本技能第二个联网点）。

设计约束：
1. 查询侧（ip_query.py + threat_store.py）永不联网；本脚本失败、断网均不影响已有离线库。
2. 仅聚合公开免费情报源；逐源检测 ETag 与新鲜度，过期源自动剔除，不污染威胁库。
3. 解析为精确 IP + CIDR 区间，按来源与类别聚合后写入 SQLite，校验通过后备份并原子替换。
4. 所有运行时产物（日志、备份、锁、临时文件）平铺在 data/ 内，保持目录层级 ≤ 2。
5. 无 pip 依赖；有限重试与超时，绝不无限等待或清空已有库。
"""
from __future__ import annotations

import sys
sys.dont_write_bytecode = True

import argparse
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import time
import urllib.request
from datetime import datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
DATA = SCRIPTS.parent / "data"
sys.path.insert(0, str(SCRIPTS))

import threat_store  # noqa: E402

DB_FILE = DATA / "threat_ips.db"
VERSION_FILE = DATA / "threat_version.json"
LOG_FILE = DATA / "threat_update.log"
LOCK_FILE = DATA / ".threat_update.lock"
CUSTOM_FILE = DATA / "custom_scam_ips.txt"

USER_AGENT = "alphasun_ip2region-threat/1.3 (offline skill updater)"
TIMEOUT = 25
TIMEOUT_LARGE = 100       # 大清单（2 MB+）允许更长读取窗口
MAX_ATTEMPTS = 2
MAX_IPS = 2_000_000
MAX_RANGES = 20_000
BACKUP_KEEP = 3
LOCK_STALE_SECONDS = 1800

FEEDS = [
    {
        "id": "blocklist_de",
        "url": "https://lists.blocklist.de/lists/all.txt",
        "mirrors": ["https://www.blocklist.de/downloads/dnsbl/all.list"],
        "format": "plain",
        "max_age_days": 14,
        "timeout": TIMEOUT_LARGE,
        "source_of_truth": "header",
    },
    {
        "id": "et_compromised",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "format": "plain",
        "max_age_days": 21,
        "source_of_truth": "header",
    },
    {
        "id": "threatview_high",
        "url": "https://threatview.io/Downloads/IP-High-Confidence-Feed.txt",
        "format": "plain",
        "max_age_days": 7,
        "source_of_truth": "header",
    },
    {
        "id": "ipsum",
        "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        "mirrors": ["https://cdn.jsdelivr.net/gh/stamparm/ipsum@master/ipsum.txt"],
        "format": "ipsum",
        "max_age_days": 10,
        "timeout": TIMEOUT_LARGE,
        "source_of_truth": "header",
    },
    {
        "id": "binary_defense",
        "url": "https://www.binarydefense.com/banlist.txt",
        "format": "plain",
        "max_age_days": 14,
        "source_of_truth": "header",
    },
    {
        "id": "feodo_c2",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "format": "feodo_csv",
        "max_age_days": 30,
        "source_of_truth": "header",
    },
]


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def log(message: str, level: str = "INFO", quiet: bool = False) -> None:
    line = "[%s] [%s] %s" % (
        datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z"), level, message)
    try:
        with LOG_FILE.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass
    if not quiet:
        print(line)


def load_state() -> dict:
    empty = {"schema_version": 1, "skill": "alphasun_ip2region",
             "updated_at": None, "sources": {}}
    if not VERSION_FILE.is_file():
        return empty
    try:
        data = json.loads(VERSION_FILE.read_text(encoding="utf-8"))
        data.setdefault("sources", {})
        return data
    except (ValueError, OSError):
        return empty


def save_state(state: dict) -> None:
    state["schema_version"] = 1
    state["skill"] = "alphasun_ip2region"
    state["updated_at"] = now()
    tmp = VERSION_FILE.with_name("threat_version.json.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, VERSION_FILE)


def acquire_lock() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    for _ in range(2):
        try:
            fd = os.open(str(LOCK_FILE), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, ("pid=%d at=%s" % (os.getpid(), now())).encode("utf-8"))
            finally:
                os.close(fd)
            return
        except FileExistsError:
            try:
                age = time.time() - LOCK_FILE.stat().st_mtime
            except OSError:
                age = 0
            if age <= LOCK_STALE_SECONDS:
                raise RuntimeError("已有威胁库更新任务在运行（锁龄 %.0f 秒），本次跳过" % age)
            try:
                LOCK_FILE.unlink()
            except OSError:
                pass
    raise RuntimeError("无法获取威胁库更新锁：%s" % LOCK_FILE)


def release_lock() -> None:
    try:
        LOCK_FILE.unlink(missing_ok=True)
    except OSError as exc:
        log("释放威胁库更新锁失败：%s" % exc, "WARN")


def parse_http_date(value: str | None):
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value)
        return dt if dt.tzinfo else dt.replace(tzinfo=datetime.now().astimezone().tzinfo)
    except (TypeError, ValueError, OverflowError):
        return None


def parse_content_date(text: str, feed_id: str):
    """从清单内容声明中解析数据日期（Last updated / Last update）。"""
    patterns = {
        "feodo_c2": r"#\s*Last updated:\s*(\d{4}-\d{2}-\d{2})",
        "ipsum": r"#\s*Last update:\s*([A-Za-z]{3},\s*\d{1,2}\s+[A-Za-z]{3}\s+\d{4})",
    }
    pat = patterns.get(feed_id)
    if not pat:
        return None
    m = re.search(pat, text[:2000])
    if not m:
        return None
    raw = m.group(1)
    try:
        if feed_id == "feodo_c2":
            return datetime.strptime(raw, "%Y-%m-%d").replace(
                tzinfo=datetime.now().astimezone().tzinfo)
        return parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None


def fetch_feed(feed: dict, state: dict, force: bool, check_only: bool):
    """返回 (entry, text_or_None, etag)。check_only 时不下载正文。"""
    meta = state["sources"].get(feed["id"], {})
    entry = {
        "source": feed["id"],
        "name": threat_store.SOURCES[feed["id"]]["name"],
        "category": threat_store.SOURCES[feed["id"]]["category"],
        "url": feed["url"],
        "status": None,
        "etag": None,
        "ip_count": 0,
        "range_count": 0,
        "message": "",
    }
    payload = None
    last_err = None
    timeout = feed.get("timeout", TIMEOUT)
    attempts = 1 if timeout > TIMEOUT else MAX_ATTEMPTS
    urls = [feed["url"]] + list(feed.get("mirrors", []))
    for url in urls:
        for attempt in range(1, attempts + 1):
            try:
                headers = {"User-Agent": USER_AGENT}
                if not force and meta.get("url") == url and meta.get("etag"):
                    headers["If-None-Match"] = meta["etag"]
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=min(20, timeout)) as resp:
                    etag = resp.headers.get("ETag") or ""
                    last_mod = resp.headers.get("Last-Modified")
                    if not check_only:
                        deadline = time.monotonic() + timeout
                        chunks = []
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            chunks.append(chunk)
                            if time.monotonic() > deadline:
                                raise TimeoutError("整体下载超过 %d 秒上限" % timeout)
                        payload = b"".join(chunks).decode("utf-8", errors="replace")
                entry["url"] = url
                entry["etag"] = etag
                # 新鲜度：优先取正文生命声明，其次 HTTP Last-Modified
                stamp = parse_content_date(payload, feed["id"]) if payload else None
                stamp = stamp or parse_http_date(last_mod)
                if stamp is not None:
                    age_days = (datetime.now().astimezone() - stamp).total_seconds() / 86400
                    if age_days > feed["max_age_days"]:
                        entry["status"] = "stale"
                        entry["message"] = "上游数据已过期（%.1f 天 > %d 天阈值），本次剔除" % (
                            age_days, feed["max_age_days"])
                        return entry, None, ""
                if (not force and etag and meta.get("url") == url
                        and meta.get("etag") == etag and meta.get("sha256")):
                    entry["status"] = "unchanged"
                    entry["ip_count"] = meta.get("ip_count", 0)
                    entry["range_count"] = meta.get("range_count", 0)
                    entry["message"] = "ETag 与本地一致，无需重新解析"
                    return entry, None, etag
                if check_only:
                    entry["status"] = "update_available"
                    entry["message"] = "检测到新版本或缺少 ETag（仅检查，未下载）"
                    return entry, None, etag
                entry["status"] = "updated"
                entry["message"] = "已获取 %d 字节" % len(payload.encode("utf-8"))
                return entry, payload, etag
            except urllib.error.HTTPError as exc:
                if exc.code == 304:
                    entry["status"] = "unchanged"
                    entry["etag"] = meta.get("etag") or ""
                    entry["ip_count"] = meta.get("ip_count", 0)
                    entry["range_count"] = meta.get("range_count", 0)
                    entry["message"] = "HTTP 304，远端内容未变"
                    return entry, None, meta.get("etag") or ""
                last_err = exc
            except Exception as exc:
                last_err = exc
            if attempt < attempts:
                time.sleep(1)
    entry["status"] = "network_error"
    entry["message"] = "拉取失败（主源+镜像各 %d 次尝试）：%s" % (attempts, last_err)
    return entry, None, ""


def is_usable(addr) -> bool:
    return not (addr.is_private or addr.is_loopback or addr.is_multicast
                or addr.is_unspecified or addr.is_link_local or addr.is_reserved)


def parse_lines(text: str, feed: dict):
    """返回 (exact_tokens, cidr_tokens)。"""
    fmt = feed["format"]
    exact, cidrs = [], []
    if fmt == "feodo_csv":
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            token = (row.get("dst_ip") or "").strip()
            if token:
                exact.append(token)
        return exact, cidrs

    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        token = parts[0].strip()
        if fmt == "ipsum" and len(parts) >= 2:
            try:
                if int(parts[1]) < 4:
                    continue  # 仅收录命中 ≥4 个黑名单的地址，降低误报
            except ValueError:
                continue
        if "/" in token:
            cidrs.append(token)
        else:
            exact.append(token)
    return exact, cidrs


def add_indicator(agg: dict, agg_ranges: dict, token: str, feed: dict, seen_date: str | None) -> str | None:
    """把单个 IP/CIDR 纳入聚合；返回 'ip' / 'range' / None。"""
    try:
        if "/" in token:
            net = ipaddress.ip_network(token, strict=False)
            if net.num_addresses > 65536:
                return None  # 拒绝超大网段，避免整段误伤
            key = (net.version, net.network_address.packed,
                   net.broadcast_address.packed, feed["id"])
            rec = agg_ranges.setdefault(key, {
                "version": net.version, "cidr": str(net),
                "category": feed["category"], "source": feed["id"],
            })
            if seen_date and (not rec.get("last_seen") or seen_date > rec["last_seen"]):
                rec["last_seen"] = seen_date
            return "range"
        addr = ipaddress.ip_address(token)
        if not is_usable(addr):
            return None
        key = (addr.version, addr.packed)
        rec = agg.setdefault(key, {"categories": set(), "sources": set(), "last_seen": set()})
        rec["categories"].add(feed["category"])
        rec["sources"].add(feed["id"])
        if seen_date:
            rec["last_seen"].add(seen_date)
        return "ip"
    except ValueError:
        return None


def read_custom(agg: dict, agg_ranges: dict) -> dict:
    """读取可选本地自定义清单（电诈/钓鱼/内部情报），不做网络请求。"""
    entry = {
        "source": "local_custom", "name": "本地自定义情报", "category": "scam_phishing",
        "status": "absent", "ip_count": 0, "range_count": 0,
        "message": "未配置 data/custom_scam_ips.txt（可选）",
    }
    if not CUSTOM_FILE.is_file():
        return entry
    feed = {"id": "local_custom", "category": "scam_phishing", "format": "plain"}
    today = datetime.now().astimezone().strftime("%Y-%m-%d")
    text = CUSTOM_FILE.read_text(encoding="utf-8-sig", errors="replace")
    exact, cidrs = parse_lines(text, feed)
    for token in exact + cidrs:
        kind = add_indicator(agg, agg_ranges, token, feed, today)
        if kind == "ip":
            entry["ip_count"] += 1
        elif kind == "range":
            entry["range_count"] += 1
    entry["status"] = "loaded"
    entry["message"] = "已加载 %d 条 IP / %d 条 CIDR" % (entry["ip_count"], entry["range_count"])
    return entry


def backup_current() -> Path | None:
    if not DB_FILE.is_file():
        return None
    stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    target = DATA / ("threat_ips.%s.db.bak" % stamp)
    shutil.copy2(DB_FILE, target)
    baks = sorted(DATA.glob("threat_ips.*.db.bak"), key=lambda p: p.name, reverse=True)
    for old in baks[BACKUP_KEEP:]:
        try:
            old.unlink()
        except OSError:
            pass
    return target


def build_db(agg: dict, agg_ranges: dict, active_sources: dict, tmp: Path) -> tuple[int, int]:
    if len(agg) > MAX_IPS or len(agg_ranges) > MAX_RANGES:
        raise ValueError("聚合条目超限：IP=%d（上限 %d），CIDR=%d（上限 %d）"
                         % (len(agg), MAX_IPS, len(agg_ranges), MAX_RANGES))
    if tmp.exists():
        tmp.unlink()
    conn = sqlite3.connect(str(tmp))
    try:
        conn.executescript(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
            "CREATE TABLE threat_ips ("
            "  ip_bytes BLOB NOT NULL, ip_version INTEGER NOT NULL, ip_text TEXT NOT NULL,"
            "  categories TEXT NOT NULL, sources TEXT NOT NULL, source_count INTEGER NOT NULL,"
            "  score INTEGER NOT NULL, last_seen TEXT, note TEXT NOT NULL,"
            "  PRIMARY KEY (ip_version, ip_bytes));"
            "CREATE TABLE threat_ranges ("
            "  ip_version INTEGER NOT NULL, start_ip BLOB NOT NULL, end_ip BLOB NOT NULL,"
            "  cidr TEXT NOT NULL, category TEXT NOT NULL, source TEXT NOT NULL,"
            "  last_seen TEXT, note TEXT NOT NULL,"
            "  PRIMARY KEY (ip_version, start_ip, end_ip, source));"
            "CREATE INDEX idx_ranges_lookup ON threat_ranges(ip_version, start_ip, end_ip);"
        )
        today = datetime.now().astimezone().strftime("%Y-%m-%d")
        conn.execute("INSERT INTO meta VALUES ('updated_at', ?)", (now(),))
        conn.execute("INSERT INTO meta VALUES ('schema_version', '1')")
        conn.execute("INSERT INTO meta VALUES ('sources', ?)",
                     (json.dumps(active_sources, ensure_ascii=False),))
        for key, meta in active_sources.items():
            conn.execute("INSERT INTO meta VALUES (?, ?)",
                         ("source." + key, json.dumps(meta, ensure_ascii=False)))
        rows = []
        for (version, blob), rec in agg.items():
            cats = [c for c in threat_store.CJK_PRIORITY if c in rec["categories"]]
            sources = sorted(rec["sources"])
            score = min(100, 40 + 20 * (len(sources) - 1)
                        + (10 if any(c in ("botnet_c2", "scam_phishing", "compromised", "malicious")
                                     for c in cats) else 0))
            rows.append((
                blob, version, str(ipaddress.ip_address(blob)),
                json.dumps(cats), json.dumps(sources), len(sources), score,
                max(rec["last_seen"]) if rec["last_seen"] else None,
                "疑似" + (" / ".join(threat_store.CATEGORY_LABELS.get(c, c) for c in cats)
                         if cats else "威胁地址"),
            ))
        conn.executemany(
            "INSERT INTO threat_ips (ip_bytes, ip_version, ip_text, categories, sources,"
            " source_count, score, last_seen, note) VALUES (?,?,?,?,?,?,?,?,?)", rows)
        range_rows = []
        for key, rec in agg_ranges.items():
            _, start, end, source = key
            label = "疑似" + threat_store.CATEGORY_LABELS.get(rec["category"], rec["category"])
            range_rows.append((
                rec["version"], start, end, rec["cidr"], rec["category"], source,
                rec.get("last_seen"), label,
            ))
        conn.executemany(
            "INSERT INTO threat_ranges (ip_version, start_ip, end_ip, cidr, category,"
            " source, last_seen, note) VALUES (?,?,?,?,?,?,?,?)", range_rows)
        conn.commit()
        ok, ip_count, range_count = threat_store.integrity_check(tmp)
        if not ok:
            raise ValueError("新威胁库完整性校验未通过")
        return ip_count, range_count
    finally:
        conn.close()


def run(args) -> int:
    state = load_state()
    results = []
    agg, agg_ranges = {}, {}
    active_sources = {}

    feeds = [dict(f, category=threat_store.SOURCES[f["id"]]["category"]) for f in FEEDS]
    for feed in feeds:
        started = time.monotonic()
        entry, payload, etag = fetch_feed(feed, state, args.force, args.check)
        entry["elapsed_s"] = round(time.monotonic() - started, 1)
        if payload is not None:
            exact, cidrs = parse_lines(payload, feed)
            today = datetime.now().astimezone().strftime("%Y-%m-%d")
            for token in exact + cidrs:
                kind = add_indicator(agg, agg_ranges, token, feed, today)
                if kind == "ip":
                    entry["ip_count"] += 1
                elif kind == "range":
                    entry["range_count"] += 1
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            entry["sha256"] = digest
            active_sources[feed["id"]] = {
                "name": entry["name"], "category": entry["category"],
                "url": entry["url"], "etag": etag, "sha256": digest,
                "ip_count": entry["ip_count"], "range_count": entry["range_count"],
                "fetched_at": now(),
            }
        elif entry["status"] == "unchanged":
            active_sources[feed["id"]] = dict(state["sources"].get(feed["id"], {}))
            active_sources[feed["id"]].setdefault("name", entry["name"])
        results.append(entry)

    custom_entry = read_custom(agg, agg_ranges)
    if custom_entry["status"] == "loaded":
        active_sources["local_custom"] = {
            "name": "本地自定义情报", "category": "scam_phishing",
            "ip_count": custom_entry["ip_count"], "range_count": custom_entry["range_count"],
            "fetched_at": now(),
        }
    results.append(custom_entry)

    summary = {}
    for r in results:
        summary[r["status"]] = summary.get(r["status"], 0) + 1

    if not args.check:
        usable = {"updated", "unchanged", "loaded"}
        if any(r["status"] in usable for r in results if r["source"] != "local_custom"):
            tmp = DB_FILE.with_name("threat_ips.db.part")
            try:
                ip_count, range_count = build_db(agg, agg_ranges, active_sources, tmp)
                bak = backup_current()
                os.replace(tmp, DB_FILE)
                state["sources"] = {
                    k: v for k, v in active_sources.items()
                    if k == "local_custom" or v.get("sha256")
                }
                save_state(state)
                db_report = {
                    "status": "replaced", "ip_count": ip_count, "range_count": range_count,
                    "size_bytes": DB_FILE.stat().st_size,
                    "backup": bak.name if bak else None,
                    "sha256": hashlib.sha256(DB_FILE.read_bytes()).hexdigest(),
                }
                log("威胁库已替换：%d 条 IP / %d 条 CIDR，备份=%s"
                    % (ip_count, range_count, db_report["backup"] or "无"),
                    "INFO", args.as_json)
            except Exception as exc:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                db_report = {"status": "failed", "error": str(exc)}
                log("威胁库构建失败，原库保持不变：%s" % exc, "ERROR", args.as_json)
        else:
            db_report = {"status": "kept", "message": "无可用情报源，保留现有威胁库"}
            log("无可用情报源，保留现有威胁库", "ERROR", args.as_json)
    else:
        db_report = {"status": "check_only", "existing": threat_store.info()}

    report = {
        "skill": "alphasun_ip2region",
        "mode": "check" if args.check else "update",
        "checked_at": now(),
        "offline_query_impact": "none",
        "summary": summary,
        "database": db_report,
        "sources": results,
    }
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("=== alphasun_ip2region 威胁情报%s ===" % ("检查" if args.check else "更新"))
        for r in results:
            print("  [%-15s] %-16s IP=%-7d CIDR=%-4d %s"
                  % (r["source"], r["status"], r["ip_count"], r["range_count"], r["message"]))
        print("汇总：%s" % (" · ".join("%s %d" % (k, v) for k, v in sorted(summary.items())) or "无"))
        print("威胁库：%s" % json.dumps(db_report, ensure_ascii=False))
        print("离线查询影响：无（现有库始终保留）")
    bad = {"failed", "network_error"}
    return 1 if (any(r["status"] in bad for r in results)
                 or db_report.get("status") == "failed") else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="threat_update.py",
        description="alphasun_ip2region 威胁情报每日增量更新器（多源聚合，SQLite 本地库）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例（从技能根目录执行）：\n"
            "  python scripts/threat_update.py --json       # 拉取并原子替换威胁库\n"
            "  python scripts/threat_update.py --check      # 仅检查远端变化与新鲜度\n"
            "  python scripts/threat_update.py --force      # 忽略 ETag 强制重建\n"
            "  可选自定义情报：data/custom_scam_ips.txt（每行一个 IP 或 CIDR，# 注释）\n"
        ),
    )
    parser.add_argument("--check", action="store_true", help="仅检查远端变化，不重建威胁库")
    parser.add_argument("--force", action="store_true", help="忽略 ETag，强制重新拉取与重建")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON 报告")
    args = parser.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    acquire_lock()
    try:
        return run(args)
    except Exception as exc:
        log("威胁更新器异常：%s" % exc, "ERROR", args.as_json)
        if args.as_json:
            print(json.dumps({"mode": "error", "error": str(exc),
                              "offline_query_impact": "none"}, ensure_ascii=False, indent=2))
        else:
            print("威胁更新器异常：%s" % exc, file=sys.stderr)
        return 1
    finally:
        release_lock()


if __name__ == "__main__":
    raise SystemExit(main())
