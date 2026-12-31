#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alphasun-ip2region 安装器（纯标准库，零网络）。

把本专家包安装到不同智能体的技能/插件目录：

  python install.py                       # 交互外默认：workbuddy-expert
  python install.py workbuddy-expert      # WorkBuddy 专家插件（复制到 my-experts/plugins）
  python install.py workbuddy-skill       # 仅安装技能到 ~/.workbuddy/skills/
  python install.py claude                # Claude Code：~/.claude/skills/
  python install.py generic --dest <dir>  # 任意智能体：复制技能到指定目录（须支持 SKILL.md）

公共选项：
  --verify    安装后在目标位置运行技能自检（44 项）
  --force     目标已存在时先删除再安装
"""
import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL_REL = Path("skills") / "alphasun_ip2region"
SKILL_SRC = HERE / SKILL_REL

# 技能完整性必需文件（threat_ips.db 可选缺失——缺失时威胁查询降级但 IP 运算不受影响）
REQUIRED = (
    ["SKILL.md",
     "scripts/ip_query.py", "scripts/ip_calc.py", "scripts/region_reverse.py",
     "scripts/selftest.py", "scripts/pack.py",
     "scripts/ip2region_util.py", "scripts/ip2region_searcher.py",
     "scripts/threat_store.py", "scripts/dns_resolve.py",
     "scripts/update.py", "scripts/threat_update.py",
     "data/ip2region_v4.xdb", "data/ip2region_v6.xdb",
     "data/version.json", "data/threat_version.json"],
    ["data/threat_ips.db"],
)


def check_integrity(skill_dir: Path, label: str) -> bool:
    """校验技能目录文件完整性（安装前后各做一次）。"""
    missing, optional_missing = [], []
    for rel in REQUIRED[0]:
        if not (skill_dir / rel).is_file():
            missing.append(rel)
    for rel in REQUIRED[1]:
        if not (skill_dir / rel).is_file():
            optional_missing.append(rel)
    if missing:
        print("❌ [%s] 技能不完整，缺少：%s" % (label, ", ".join(missing)))
        return False
    note = ("（提示：%s 缺失，威胁查询将不可用，其余能力不受影响）" % ", ".join(optional_missing)
            if optional_missing else "完整（含离线数据与威胁库）")
    print("✅ [%s] 技能完整性通过：%s" % (label, note))
    return True


def copy_tree(src: Path, dst: Path, force: bool) -> bool:
    if dst.exists():
        if not force:
            print("⚠️ 目标已存在：%s（加 --force 覆盖）" % dst)
            return False
        shutil.rmtree(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)

    def ignore(d, names):
        return [n for n in names if n in (".git", "__pycache__")
                or n.endswith((".bak", ".log", ".part"))]

    shutil.copytree(src, dst, ignore=ignore)
    return True


def run_selftest(skill_dir: Path) -> bool:
    print("… 运行目标位置自检")
    proc = subprocess.run([sys.executable, str(skill_dir / "scripts" / "selftest.py")],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    tail = (proc.stdout or proc.stderr or "").strip().splitlines()
    print("\n".join("   " + ln for ln in tail[-3:]))
    return proc.returncode == 0


def workbuddy_expert(force: bool, verify: bool) -> int:
    """安装到 WorkBuddy 专家市场并尝试注册。"""
    home = Path.home()
    config_dir = Path(__import__("os").environ.get("WORKBUDDY_CONFIG_DIR") or (home / ".workbuddy"))
    mkt = config_dir / "plugins" / "marketplaces" / "my-experts" / "plugins" / HERE.name
    if not copy_tree(HERE, mkt, force):
        return 1
    print("✅ 已安装专家包到：%s" % mkt)
    if not check_integrity(mkt / SKILL_REL, "WorkBuddy 专家"):
        return 1

    # 尝试定位并调用 expert-manager 的注册脚本
    registered = False
    manager_root = Path(__file__).resolve().parents[1]
    candidates = []
    wb = config_dir.parent
    for base in {Path(__file__).resolve().drive + "/AI/WorkBuddy/versions", wb}:
        base = Path(base)
        if base.is_dir():
            candidates += sorted(base.glob("*/resources/app.asar.unpacked/resources/plugins/"
                                           "workbuddy-builtin/skills/expert-manager/scripts/register_expert.py"))
    if candidates:
        proc = subprocess.run([sys.executable, str(candidates[-1]), str(mkt)],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        ok_line = [ln for ln in (proc.stdout or "").splitlines() if "Registered" in ln or "Updated" in ln]
        registered = proc.returncode == 0
        print("✅ 注册：" + (ok_line[-1].strip() if ok_line else ("成功" if registered else "失败，见下方手动命令")))
    if not registered:
        print("ℹ️ 手动注册命令（任选其一）：")
        print("   python <WorkBuddy安装目录>/.../expert-manager/scripts/register_expert.py \"%s\"" % mkt)
    if verify:
        return 0 if run_selftest(mkt / SKILL_REL) else 1
    return 0


def install_skill(dest: Path, force: bool, verify: bool, label: str) -> int:
    if not SKILL_SRC.is_dir():
        print("❌ 找不到技能源目录：%s" % SKILL_SRC)
        return 1
    if not copy_tree(SKILL_SRC, dest, force):
        return 1
    print("✅ 已安装技能到：%s" % dest)
    if not check_integrity(dest, label):
        return 1
    if verify:
        return 0 if run_selftest(dest) else 1
    return 0


def _version() -> str:
    meta = HERE / ".codebuddy-plugin" / "plugin.json"
    try:
        return json.loads(meta.read_text(encoding="utf-8")).get("version", "?")
    except (OSError, ValueError):
        return "?"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="alphasun-ip2region 专家/技能安装器（零网络、零第三方依赖）")
    parser.add_argument("target", nargs="?", default="workbuddy-expert",
                        choices=["workbuddy-expert", "workbuddy-skill", "claude", "generic"],
                        help="安装目标（默认 workbuddy-expert）")
    parser.add_argument("--dest", help="generic 模式的目标目录（技能将安装到 <dest>/alphasun_ip2region）")
    parser.add_argument("--force", action="store_true", help="目标已存在时覆盖")
    parser.add_argument("--verify", action="store_true", help="安装后运行技能自检")
    args = parser.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    print("alphasun-ip2region · IP地址查询和规划专家 v%s" % _version())
    print("源目录：%s\n" % HERE)

    if args.target == "workbuddy-expert":
        return workbuddy_expert(args.force, args.verify)
    if args.target == "workbuddy-skill":
        dest = Path(__import__("os").environ.get("WORKBUDDY_CONFIG_DIR", str(Path.home() / ".workbuddy"))) / "skills" / "alphasun_ip2region"
        return install_skill(dest, args.force, args.verify, "WorkBuddy 技能")
    if args.target == "claude":
        dest = Path.home() / ".claude" / "skills" / "alphasun_ip2region"
        return install_skill(dest, args.force, args.verify, "Claude Code 技能")
    if args.target == "generic":
        if not args.dest:
            print("❌ generic 模式需要 --dest <目录>")
            return 2
        return install_skill(Path(args.dest).expanduser() / "alphasun_ip2region",
                             args.force, args.verify, "通用智能体技能")
    return 2


if __name__ == "__main__":
    sys.exit(main())
