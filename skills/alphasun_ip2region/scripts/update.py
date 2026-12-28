#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alphasun_ip2region 数据更新器 —— 本技能唯一的联网点。

设计约束：
1. 查询侧（ip_query.py）永不联网；本脚本失败、断网、被禁用都不影响已有离线查询。
2. 先用 HEAD / ETag 轻量比对，仅在内容确实变化时下载（平时几乎零流量）。
3. 下载后经 SHA256 + xdb 头部版本 + 基准 IP 试查三重校验，通过才原子替换。
4. 替换前自动备份旧库；任何异常都保留原库并清理临时文件。
5. 所有网络重试均为有限次数且带超时，无 while True、无无限退避、无死锁。
"""
from __future__ import annotations

import sys
sys.dont_write_bytecode = True  # 运行时不生成 __pycache__，保持技能目录干净

import argparse
import hashlib
import json
import os
import shutil
import time
import urllib.request
from datetime import datetime
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
SKILL_ROOT = SCRIPTS.parent
DATA = SKILL_ROOT / "data"
LOG_FILE = DATA / "update.log"
VERSION_FILE = DATA / "version.json"
LOCK_FILE = DATA / ".update.lock"
sys.path.insert(0, str(SCRIPTS))

import ip2region_util as util            # noqa: E402
import ip2region_searcher as searcher    # noqa: E402

UPSTREAM_BASE = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data"
UPSTREAM_REPO = "https://github.com/lionsoul2014/ip2region"
USER_AGENT = "alphasun_ip2region/1.2 (offline skill updater)"
TIMEOUT_HEAD = 20
TIMEOUT_GET = 180
MAX_ATTEMPTS = 2
LOCK_STALE_SECONDS = 1800
BACKUP_KEEP = 5

SPECS = {
    "IPv4": {
        "file": DATA / "ip2region_v4.xdb",
        "url": UPSTREAM_BASE + "/ip2region_v4.xdb",
        "version": util.IPv4,
        "header_ip_version": 4,
        "probes": ["1.2.3.4", "113.118.113.77", "8.8.8.8"],
    },
    "IPv6": {
        "file": DATA / "ip2region_v6.xdb",
        "url": UPSTREAM_BASE + "/ip2region_v6.xdb",
        "version": util.IPv6,
        "header_ip_version": 6,
        "probes": ["240e:3b7:3272:d8d0:db09:c067:8d59:539e",
                   "2604:a840:3::a04d"],
    },
}


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def log(message: str, level: str = "INFO", quiet: bool = False) -> None:
    line = "[%s] [%s] %s" % (
        datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z"), level, message)
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass
    if not quiet:
        print(line)


def load_state() -> dict:
    empty = {
        "schema_version": 1,
        "skill": "alphasun_ip2region",
        "upstream": UPSTREAM_REPO + "/tree/master/data",
        "updated_at": None,
        "databases": {},
    }
    if not VERSION_FILE.is_file():
        return empty
    try:
        data = json.loads(VERSION_FILE.read_text(encoding="utf-8"))
        data.setdefault("databases", {})
        return data
    except (ValueError, OSError):
        return empty


def save_state(state: dict) -> None:
    state["schema_version"] = 1
    state["skill"] = "alphasun_ip2region"
    state["upstream"] = UPSTREAM_REPO + "/tree/master/data"
    state["updated_at"] = now()
    tmp = VERSION_FILE.with_name("version.json.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, VERSION_FILE)


def acquire_lock() -> None:
    """原子文件锁，含陈旧锁回收；最多尝试 2 次，绝不无限等待。

    所有运行时产物（日志、备份、锁、临时文件）均平铺在 data/ 内，
    不创建任何子目录，确保目录层级始终 ≤ 2。
    """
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
                raise RuntimeError("已有更新任务在运行（锁龄 %.0f 秒），本次跳过" % age)
            try:
                LOCK_FILE.unlink()
            except OSError:
                pass
    raise RuntimeError("无法获取更新锁，请检查 %s" % LOCK_FILE)


def release_lock() -> None:
    try:
        LOCK_FILE.unlink(missing_ok=True)
    except OSError as exc:
        log("释放更新锁失败：%s" % exc, "WARN")


def head_meta(url: str):
    """HEAD 取 ETag 与 Content-Length；有限重试。"""
    last = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=TIMEOUT_HEAD) as resp:
                etag = resp.headers.get("ETag") or ""
                length = int(resp.headers.get("Content-Length") or 0)
                return etag, length
        except Exception as exc:
            last = exc
            if attempt < MAX_ATTEMPTS:
                time.sleep(1)
    raise RuntimeError("HEAD 失败（重试 %d 次）：%s" % (MAX_ATTEMPTS, last))


def download(url: str, dest: Path, expected_len: int) -> int:
    """下载到 .part 临时文件；一次性读取并校验长度，无流式死循环。"""
    last = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=TIMEOUT_GET) as resp:
                payload = resp.read()
            if not payload:
                raise IOError("下载内容为空")
            if expected_len and len(payload) != expected_len:
                raise IOError("下载长度不符：期望 %d，实际 %d" % (expected_len, len(payload)))
            dest.write_bytes(payload)
            return len(payload)
        except Exception as exc:
            last = exc
            try:
                dest.unlink(missing_ok=True)
            except OSError:
                pass
            if attempt < MAX_ATTEMPTS:
                time.sleep(1)
    raise RuntimeError("下载失败（重试 %d 次）：%s" % (MAX_ATTEMPTS, last))


def validate_xdb(path: Path, spec: dict):
    """三重校验：文件大小/结构 -> 头部 IP 版本 -> 基准 IP 试查。"""
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError("文件为空或不存在")
    util.verify_from_file(str(path))
    header = util.load_header_from_file(str(path))
    detected = util.version_from_header(header)
    if detected is None or detected.id != spec["header_ip_version"]:
        raise ValueError("xdb 头部 IP 版本不符：期望 %s，实际 %s"
                         % (spec["header_ip_version"], detected))
    buffer = util.load_content_from_file(str(path))
    engine = searcher.new_with_buffer(spec["version"], buffer)
    hits = 0
    for ip in spec["probes"]:
        if engine.search(ip):
            hits += 1
    if hits == 0:
        raise ValueError("基准 IP 试查全部未命中，数据疑似损坏")
    return sha256_file(path), hits


def backup_current(file: Path):
    """替换前备份旧库，保留最近 BACKUP_KEEP 份；备份平铺在 data/ 内不建子目录。"""
    if not file.is_file():
        return None
    stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    target = DATA / ("%s.%s.xdb.bak" % (file.stem, stamp))
    shutil.copy2(file, target)
    baks = sorted(DATA.glob("%s.*.xdb.bak" % file.stem), key=lambda p: p.name, reverse=True)
    for old in baks[BACKUP_KEEP:]:
        try:
            old.unlink()
        except OSError:
            pass
    return target


def meta_entry(name: str, spec: dict, etag: str, size: int, sha: str, hits: int) -> dict:
    return {
        "file": spec["file"].name,
        "url": spec["url"],
        "etag": etag,
        "size_bytes": size,
        "sha256": sha,
        "fetched_at": now(),
        "probe_hits": hits,
        "note": name,
    }


def run_check_or_update(args) -> int:
    state = load_state()
    state.setdefault("databases", {})
    results = []

    for name, spec in SPECS.items():
        entry = {
            "database": name,
            "file": spec["file"].name,
            "status": None,
            "remote_etag": None,
            "size_bytes": None,
            "sha256": None,
            "message": "",
        }
        try:
            etag, length = head_meta(spec["url"])
            entry["remote_etag"] = etag
            entry["size_bytes"] = length
        except Exception as exc:
            entry["status"] = "network_error"
            entry["message"] = str(exc)
            results.append(entry)
            if not args.check:
                log("[%s] 网络不可用，保留现有离线库：%s" % (name, exc), "ERROR", args.as_json)
            continue

        file = spec["file"]
        local = state["databases"].get(name, {})
        unchanged = bool(
            file.is_file() and etag and local.get("etag") == etag
            and local.get("sha256") and local.get("sha256") == sha256_file(file)
        )

        if args.baseline:
            if not file.is_file():
                entry["status"] = "failed"
                entry["message"] = "本地库不存在，无法建立基线"
            else:
                sha, hits = validate_xdb(file, spec)
                state["databases"][name] = meta_entry(name, spec, etag, file.stat().st_size, sha, hits)
                entry.update(status="baseline", sha256=sha,
                             message="已记录本地库与远端 ETag 基线")
            results.append(entry)
            continue

        if unchanged and not args.force:
            entry["status"] = "unchanged"
            entry["sha256"] = local.get("sha256")
            entry["message"] = "远端 ETag 与本地一致，无需下载"
            results.append(entry)
            if not args.check:
                log("[%s] 无变化（ETag %s）" % (name, etag), "INFO", args.as_json)
            continue

        if args.check:
            entry["status"] = "update_available"
            entry["message"] = "检测到新版本（仅检查，未下载）"
            results.append(entry)
            continue

        tmp = file.with_name(file.name + ".part")
        try:
            downloaded = download(spec["url"], tmp, length)
            sha, hits = validate_xdb(tmp, spec)
            bak = backup_current(file)
            os.replace(tmp, file)
            state["databases"][name] = meta_entry(name, spec, etag, downloaded, sha, hits)
            entry.update(status="updated", sha256=sha,
                         message="已更新（%d 字节，备份：%s）"
                                 % (downloaded, bak.name if bak else "无"))
            log("[%s] 更新成功：%s" % (name, entry["message"]), "INFO", args.as_json)
        except Exception as exc:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            entry["status"] = "failed"
            entry["message"] = str(exc)
            log("[%s] 更新失败，原库保持不变：%s" % (name, exc), "ERROR", args.as_json)
        results.append(entry)

    if args.baseline:
        save_state(state)
        log("基线已写入 %s" % VERSION_FILE.name, "INFO", args.as_json)
    elif not args.check and any(r["status"] == "updated" for r in results):
        save_state(state)

    summary = {}
    for r in results:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    report = {
        "skill": "alphasun_ip2region",
        "mode": "check" if args.check else ("baseline" if args.baseline else "update"),
        "checked_at": now(),
        "offline_query_impact": "none",
        "summary": summary,
        "results": results,
    }
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("=== alphasun_ip2region 数据%s ===" % (
            "检查" if args.check else ("基线" if args.baseline else "更新")))
        for r in results:
            print("  [%-4s] %-8s %s" % (r["database"], r["status"], r["message"]))
        print("汇总：%s" % (" · ".join("%s %d" % (k, v) for k, v in sorted(summary.items())) or "无"))
        print("离线查询影响：无（现有库始终保留）")
    bad = {"failed", "network_error"}
    return 1 if any(r["status"] in bad for r in results) else 0


def run_rollback(args) -> int:
    state = load_state()
    state.setdefault("databases", {})
    lines = []
    failed = False
    for name, spec in SPECS.items():
        baks = sorted(DATA.glob("%s.*.xdb.bak" % spec["file"].stem),
                      key=lambda p: p.name, reverse=True)
        if not baks:
            lines.append("  [%s] 无可用备份，跳过" % name)
            failed = True
            continue
        chosen = baks[0]
        try:
            sha, hits = validate_xdb(chosen, spec)
            shutil.copy2(chosen, spec["file"])
            meta = state["databases"].get(name, {})
            meta.update({
                "sha256": sha,
                "fetched_at": now(),
                "etag": None,
                "note": "rolled back from %s；下次自动更新会重新拉取最新版" % chosen.name,
            })
            state["databases"][name] = meta
            lines.append("  [%s] 已从 %s 回滚" % (name, chosen.name))
            log("[%s] 已回滚至 %s" % (name, chosen.name), "WARN", args.as_json)
        except Exception as exc:
            lines.append("  [%s] 回滚失败：%s" % (name, exc))
            failed = True
            log("[%s] 回滚失败：%s" % (name, exc), "ERROR", args.as_json)
    save_state(state)
    if not args.as_json:
        print("=== 回滚结果 ===")
        print("\n".join(lines))
        print("注意：回滚后 ETag 置空，下次定期更新会重新拉取官方最新版。")
    else:
        print(json.dumps({"mode": "rollback", "at": now(), "lines": lines},
                         ensure_ascii=False, indent=2))
    return 1 if failed else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="update.py",
        description="alphasun_ip2region 离线库更新器（本技能唯一联网点）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例（从技能根目录执行）：\n"
            "  python scripts/update.py --check       # 只比对 ETag，不下载\n"
            "  python scripts/update.py               # 有变化才下载、校验、原子替换\n"
            "  python scripts/update.py --force       # 忽略 ETag，强制重新拉取\n"
            "  python scripts/update.py --baseline    # 首次安装后建立版本基线\n"
            "  python scripts/update.py --rollback    # 回滚到最近一次备份\n"
        ),
    )
    parser.add_argument("--check", action="store_true", help="仅检查远端是否有更新")
    parser.add_argument("--force", action="store_true", help="忽略 ETag 强制更新")
    parser.add_argument("--baseline", action="store_true", help="建立本地版本基线，不下载数据")
    parser.add_argument("--rollback", action="store_true", help="从最近备份回滚")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON 报告")
    args = parser.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    acquire_lock()
    try:
        if args.rollback:
            return run_rollback(args)
        return run_check_or_update(args)
    except Exception as exc:
        log("更新器异常：%s" % exc, "ERROR", args.as_json)
        if args.as_json:
            print(json.dumps({"mode": "error", "error": str(exc),
                              "offline_query_impact": "none"}, ensure_ascii=False, indent=2))
        else:
            print("更新器异常：%s" % exc, file=sys.stderr)
        return 1
    finally:
        release_lock()


if __name__ == "__main__":
    raise SystemExit(main())
