#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alphasun_ip2region 自检。

六层保证：
1. 结构：目录层级 ≤ 2、无第三层/过时目录、SKILL.md 官方 8 个必填字段齐全。
2. 静态：查询脚本无网络能力；运行时源码无硬编码外部路径。
3. 完整性：必需文件与版本清单、xdb 头部校验。
4. 动态：切断 socket / urlopen 后查询能力仍完整可用。
5. 可移植：从任意工作目录调用仍能定位自身数据与引擎。
6. 零残留：不产生 __pycache__ / .part / 更新锁 / 冗余备份。
"""
from __future__ import annotations

import sys
sys.dont_write_bytecode = True  # 自检过程本身也不得污染技能目录

import json
import os
import socket
import subprocess
import urllib.request
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
DATA = ROOT / "data"

REQUIRED_FRONTMATTER = (
    "name", "display_name", "display_name_en", "description",
    "description_zh", "description_en", "version", "author",
)

PASSED = []
FAILED = []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(name)
    tag = "PASS" if condition else "FAIL"
    print("  [%s] %s%s" % (tag, name, (" · " + detail) if detail else ""))


def frontmatter_keys(path: Path) -> set:
    """极简 frontmatter 键提取，不依赖 PyYAML（技能零第三方依赖）。"""
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---"):
        return set()
    block = text.split("---", 2)[1]
    keys = set()
    for line in block.splitlines():
        if line and not line[0].isspace() and ":" in line:
            keys.add(line.split(":", 1)[0].strip())
    return keys


def block_network() -> None:
    def denied(*_args, **_kwargs):
        raise AssertionError("离线技能发起了网络调用")

    socket.socket = denied
    socket.create_connection = denied
    socket.getaddrinfo = denied
    socket.gethostbyname = denied
    urllib.request.urlopen = denied


def main() -> int:
    print("=" * 66)
    print("alphasun_ip2region 自检 · %s" % ROOT)
    print("=" * 66)

    print("\n[1] 结构规范：两层目录 + 官方必填字段")
    deep = [p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*")
            if len(p.relative_to(ROOT).parts) > 2]
    check("目录层级 ≤ 2（无第三层目录/文件）", not deep,
          "越界：%s" % deep[:5] if deep else "全部合规")

    legacy = [d for d in ("vendor", "logs", "data/backup") if (ROOT / d).is_dir()]
    check("无过时目录（vendor / logs / data/backup）", not legacy,
          "残留：%s" % legacy if legacy else "已清除")

    keys = frontmatter_keys(ROOT / "SKILL.md")
    missing = [k for k in REQUIRED_FRONTMATTER if k not in keys]
    check("SKILL.md 8 个官方必填字段齐全", not missing,
          "缺失：%s" % missing if missing else "字段齐全")

    print("\n[2] 静态：零网络能力 / 零外部路径依赖")
    forbidden = ["import socket", "import urllib", "import requests",
                 "import http.client", "urlopen("]
    for fname in ("ip_query.py", "threat_store.py", "region_reverse.py", "ip_calc.py"):
        source = (SCRIPTS / fname).read_text(encoding="utf-8")
        hits = [token for token in forbidden if token in source]
        check("%s 无网络模块/调用" % fname, not hits,
              "命中：%s" % hits if hits else "零网络依赖")

    # 只扫描运行时源码，不扫描本自检脚本（避免检查标记自指）
    names = ("ip_query.py", "threat_store.py", "region_reverse.py", "ip_calc.py", "dns_resolve.py", "update.py",
             "threat_update.py", "ip2region_util.py", "ip2region_searcher.py", "pack.py")
    scanned = [SCRIPTS / n for n in names if (SCRIPTS / n).is_file()]
    all_code = "\n".join(p.read_text(encoding="utf-8") for p in scanned)
    markers = [".workbuddy", "site-packages", "D:/SynologyDrive",
               r"D:\SynologyDrive", r"C:\Users", "/home/"]
    leaked = [m for m in markers if m in all_code]
    check("运行时源码无硬编码外部路径", not leaked,
          "命中：%s" % leaked if leaked else "仅依赖 __file__ 相对定位（%d 个源码）" % len(scanned))

    print("\n[3] 文件完整性")
    required = [
        SCRIPTS / "ip_query.py", SCRIPTS / "threat_store.py", SCRIPTS / "region_reverse.py",
        SCRIPTS / "ip_calc.py", SCRIPTS / "dns_resolve.py",
        SCRIPTS / "update.py", SCRIPTS / "threat_update.py", SCRIPTS / "selftest.py",
        SCRIPTS / "ip2region_util.py", SCRIPTS / "ip2region_searcher.py",
        ROOT / "SKILL.md", ROOT / "references" / "technical.md",
        DATA / "ip2region_v4.xdb", DATA / "ip2region_v6.xdb", DATA / "version.json",
        DATA / "threat_version.json",
    ]
    missing_files = [p.relative_to(ROOT).as_posix() for p in required if not p.is_file()]
    check("技能文件齐备（%d 项）" % len(required), not missing_files,
          "缺失：%s" % missing_files if missing_files else "全部就位")
    if (DATA / "version.json").is_file():
        try:
            manifest = json.loads((DATA / "version.json").read_text(encoding="utf-8"))
            ok = {"IPv4", "IPv6"}.issubset(set(manifest.get("databases", {})))
        except (ValueError, OSError):
            ok = False
        check("版本清单有效", ok)

    print("\n[4] 动态：切断网络后执行查询")
    block_network()
    blocked = False
    try:
        socket.getaddrinfo("example.com", 80)
    except AssertionError:
        blocked = True
    except Exception:
        blocked = True
    check("网络出口确已切断", blocked)

    sys.path.insert(0, str(SCRIPTS))
    import ip_query
    import threat_store

    r1 = ip_query.query_one("1.2.3.4")
    check("IPv4 境外地址命中", r1["found"] and r1["country_code"] == "AU", r1["region"])

    r2 = ip_query.query_one("113.118.113.77")
    check("IPv4 国内地址解析", r2["country"] == "中国" and r2["province"] == "广东省", r2["region"])

    r3 = ip_query.query_one("240e:3b7:3272:d8d0:db09:c067:8d59:539e")
    check("IPv6 地址命中", r3["found"] and r3["country"] == "中国", r3["region"])

    r4 = ip_query.query_one("::")
    check("未命中地址安全返回", (not r4["found"]) and r4["error"] is None,
          "found=%s error=%s" % (r4["found"], r4["error"]))

    for bad in ["999.1.1.1", "not-an-ip", "1.2.3.4:80"]:
        rec = ip_query.query_one(bad)
        check("非法输入被拒绝：%s" % bad, rec["error"] == "invalid_ip")

    sample = ["1.2.3.4", "8.8.8.8", "113.118.113.77"]
    first = [ip_query.query_one(x)["region"] for x in sample]
    second = [ip_query.query_one(x)["region"] for x in sample]
    check("批量查询结果可复现", first == second and any(first))

    info = ip_query.build_info()
    check("本地库状态可读（零联网）",
          all(v["exists"] and v.get("verified") for v in info["databases"].values()),
          "库数量=%d" % len(info["databases"]))

    tinfo = info["threat_database"]
    if tinfo["exists"]:
        check("威胁库本地可读且完整（零联网）", tinfo.get("verified"),
              "IP=%s CIDR=%s" % (tinfo.get("ip_count"), tinfo.get("range_count")))
        import sqlite3
        conn = sqlite3.connect("file:%s?mode=ro" % threat_store.THREAT_DB.as_posix(), uri=True)
        try:
            sample = conn.execute("SELECT ip_text FROM threat_ips LIMIT 1").fetchone()
        finally:
            conn.close()
        if sample:
            rec = ip_query.query_one(sample[0])
            check("断网状态下威胁命中可判定", rec.get("threat_suspected") is True,
                  "%s → %s" % (sample[0], rec.get("threat_suspected_label")))
    else:
        check("威胁库尚未初始化（可选，运行 threat_update.py 建立）", True)

    import dns_resolve
    check("域名判定边界（排除非法 IP / 端口 / 单标签）",
          dns_resolve.is_domain("163.com") and dns_resolve.is_domain("www.163.com")
          and not dns_resolve.is_domain("999.1.1.1")
          and not dns_resolve.is_domain("1.2.3.4:80")
          and not dns_resolve.is_domain("not-an-ip")
          and not dns_resolve.is_domain("localhost"))

    # 断网下：本地 hosts 映射命中 → 归属查询仍完整可用，零网络
    recs, qs, used = ip_query.resolve_inputs(
        ["163.com"], allow_network=False, hosts={"163.com": "114.114.114.114"})
    check("断网下本地 hosts 优先解析并命中归属",
          len(recs) == 1 and recs[0]["found"] and recs[0]["country"] == "中国"
          and qs[0]["method"] == "local_hosts" and not used,
          "method=%s dns_used=%s" % (qs[0]["method"], used))

    # 断网且无本地映射：安全降级，不抛栈
    recs, qs, used = ip_query.resolve_inputs(
        ["163.com"], allow_network=True, hosts={})
    check("断网下域名解析失败安全降级",
          len(recs) == 1 and recs[0]["error"] and recs[0]["dns_status"] == "dns_error"
          and qs[0]["error"] is not None,
          str(qs[0]["error"])[:60])

    # 网络不可用短路：后续域名不再发起解析请求
    short = dns_resolve.resolve_domain("b.example", allow_network=True,
                                       force_network_error="网络不可用")
    check("网络不可用时后续 DNS 短路降级",
          short["network_error"] and "已跳过" in (short["error"] or ""))

    # 模拟联网解析链路：域名 → IP → 归属 + 威胁库
    original = dns_resolve.resolve_domain
    try:
        dns_resolve.resolve_domain = lambda d, **kw: {
            "domain": d, "status": "resolved", "ips": ["101.32.189.19"],
            "ip_count": 1, "elapsed_ms": 1.0, "method": "system_getaddrinfo",
            "offline": False, "network_error": False, "error": None,
        }
        recs, qs, used = ip_query.resolve_inputs(["example.test"], allow_network=True)
    finally:
        dns_resolve.resolve_domain = original
    check("域名 → IP → 归属与威胁链路完整",
          used and len(recs) == 1 and recs[0]["found"]
          and recs[0]["input_type"] == "domain" and recs[0]["dns_resolved"]
          and recs[0]["threat_suspected"],
          "%s → %s → %s" % (recs[0]["input"], recs[0]["ip"], recs[0]["threat_suspected_label"]))

    import region_reverse
    rev = region_reverse.reverse("中国|广东省|湛江市")
    check("断网下按地区反查 IP 段命中",
          rev["offline"] and rev["count"] > 0
          and rev["by_version"].get("IPv4", 0) > 0
          and rev["by_version"].get("IPv6", 0) > 0,
          "共 %d 段（IPv4 %d / IPv6 %d）" % (
              rev["count"], rev["by_version"].get("IPv4", 0), rev["by_version"].get("IPv6", 0)))
    rev_short = region_reverse.reverse("湛江市")
    check("单关键词地区反查与多级条件等价",
          rev_short["count"] == rev["count"]
          and rev_short["filter"] == {"keyword": "湛江市"})
    rev_v4 = region_reverse.reverse("中国/广东省/湛江市", versions=("IPv4",),
                                    merge=True, isp="电信")
    check("版本 / 运营商过滤与相邻段合并生效",
          rev_v4["count"] > 0 and all(r["version"] == "IPv4" and r["isp"] == "电信"
                                      for r in rev_v4["results"]))
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        for ext in (".csv", ".md"):
            out = Path(td) / ("city_ips" + ext)
            region_reverse.export_file(rev["results"], out)
            check("反查清单导出 %s 可用" % ext,
                  out.is_file() and out.stat().st_size > 100 and out.read_text(encoding="utf-8-sig").strip())

    import ip_calc

    class _A:
        pass

    ca = _A(); ca.ip = "192.168.1.1"
    cinfo = ip_calc.cmd_info(ca)
    check("IP 结构与分类判定（C 类私有）",
          cinfo["address_class"] == "C 类" and cinfo["class_default_mask"] == "255.255.255.0"
          and "RFC 1918" in " ".join(cinfo["scopes"]), cinfo["binary"])

    cs = _A(); cs.target = "192.168.1.10/26"; cs.mask = None; cs.prefix = None; cs.binary = True
    csub = ip_calc.cmd_subnet(cs)
    check("四大基础计算（网络/广播/范围/主机数）",
          csub["network_address"] == "192.168.1.0"
          and csub["broadcast_address"] == "192.168.1.63"
          and csub["usable_range"] == "192.168.1.1 – 192.168.1.62"
          and csub["usable_hosts"] == 62
          and csub.get("and_operation", {}).get("broadcast_binary", "").endswith("00111111"),
          csub["formula"])

    cp = _A(); cp.network = "192.168.1.0/24"; cp.mask = None
    cp.new_prefix = None; cp.subnets = 4; cp.hosts_per_subnet = None; cp.limit = 32
    csp = ip_calc.cmd_split(cp)
    check("子网划分（借位与主机数）",
          csp["subnet_count"] == 4 and csp["borrowed_bits"] == 2
          and csp["hosts_per_subnet"] == 62 and csp["subnets"][-1]["cidr"] == "192.168.1.192/26")

    cm = _A(); cm.ip1 = "192.168.1.10"; cm.ip2 = "192.168.1.200"; cm.mask = "255.255.255.0"
    csame = ip_calc.cmd_same(cm)
    cm.ip2 = "192.168.2.10"
    cdiff = ip_calc.cmd_same(cm)
    check("同网段判断（交换机 / 路由器）",
          csame["same_subnet"] and not cdiff["same_subnet"] and "binary_and" in csame)

    cu = _A(); cu.networks = ["192.168.0.0/24", "192.168.1.0/24", "192.168.2.0/24", "192.168.3.0/24"]
    csup = ip_calc.cmd_supernet(cu)
    check("超网合并 / 路由聚合",
          csup["aggregated_count"] == 1 and csup["aggregated"][0]["cidr"] == "192.168.0.0/22"
          and csup["saved_entries"] == 3 and csup["compression_pct"] == 75.0)

    cv = _A(); cv.network = "192.168.10.0/24"; cv.mask = None; cv.requirements = "A:50,B:20,C:10"
    cvlsm = ip_calc.cmd_vlsm(cv)
    check("VLSM 可变长子网规划",
          len(cvlsm["allocations"]) == 3 and cvlsm["allocations"][0]["cidr"] == "192.168.10.0/26"
          and cvlsm["allocations"][1]["cidr"] == "192.168.10.64/27"
          and cvlsm["allocated_addresses"] == 112 and cvlsm["utilization_pct"] > 0)

    bad_cases = [
        (cs, "target", "999.1.1.1/24", ip_calc.cmd_subnet),
        (cs, "target", "192.168.1.1", ip_calc.cmd_subnet),
    ]
    errs = []
    for obj, attr, val, fn in bad_cases:
        setattr(obj, attr, val)
        if attr == "target" and val == "192.168.1.1":
            obj.mask = "255.0.255.0"
        try:
            fn(obj)
        except ip_calc.CalcError as exc:
            errs.append(str(exc))
    cs.target = "192.168.1.10/26"; cs.mask = None
    check("非法输入与非连续掩码安全降级（中文错误）",
          len(errs) == 2 and "无效的 IP" in errs[0] and "非连续子网掩码" in errs[1])

    print("\n[5] 路径无关性：从任意工作目录调用")
    anchor = Path(sys.executable).anchor
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS / "ip_query.py"), "--json", "1.2.3.4"],
            cwd=str(anchor), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=60, env=env,
        )
        portable = proc.returncode == 0 and '"found": true' in proc.stdout
        detail = "cwd=%s rc=%d" % (anchor, proc.returncode)
    except Exception as exc:
        portable, detail = False, str(exc)
    check("任意 cwd 下独立调用成功", portable, detail)

    try:
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS / "ip_query.py"), "--region", "中国/广东省/湛江市",
             "--ip-version", "IPv4", "--limit", "1", "--json"],
            cwd=str(anchor), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=60, env=env,
        )
        rev_portable = proc.returncode == 0 and '"mode": "region_reverse"' in proc.stdout
        rev_detail = "cwd=%s rc=%d" % (anchor, proc.returncode)
    except Exception as exc:
        rev_portable, rev_detail = False, str(exc)
    check("任意 cwd 下按地区反查成功", rev_portable, rev_detail)

    print("\n[6] 运行零残留")
    caches = [p.relative_to(ROOT).as_posix() for p in ROOT.rglob("__pycache__")]
    check("无 __pycache__ 残留", not caches, "%s" % caches if caches else "目录保持干净")

    parts = [p.name for p in ROOT.rglob("*.part")]
    has_lock = (DATA / ".update.lock").exists()
    check("无 .part / 更新锁残留", not parts and not has_lock)

    xdb_baks = sorted(DATA.glob("*.xdb.bak"))
    threat_baks = sorted(DATA.glob("threat_ips.*.db.bak"))
    check("备份数量受控（xdb ≤ 6 / 威胁库 ≤ 3；保留上限+1 容忍历史遗留）",
          len(xdb_baks) <= 6 and len(threat_baks) <= 3,
          "xdb=%d 威胁库=%d" % (len(xdb_baks), len(threat_baks)))

    print("\n" + "=" * 66)
    print("结果：%d 通过 / %d 失败" % (len(PASSED), len(FAILED)))
    if FAILED:
        print("失败项：" + "、".join(FAILED))
    print("=" * 66)
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
