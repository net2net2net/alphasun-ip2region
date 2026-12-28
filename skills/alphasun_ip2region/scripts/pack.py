#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alphasun_ip2region 安装包构建与校验（零第三方依赖）。

默认产出 zip 根布局（SKILL.md 位于包根）+ 全量 46 MB 离线库。
--wrapped  产出 {skill-name}/ 包裹布局（官方图示备选）
--slim     排除 xdb，产出瘦身包（安装后首次需联网拉取数据）
--verify   只校验已有包，自动识别布局与是否瘦身

打包前强制校验：8 个官方必填 frontmatter 字段、目录层级 ≤ 2、必需文件齐备。
"""
from __future__ import annotations

import sys
sys.dont_write_bytecode = True  # 运行时不生成 __pycache__，保持技能目录干净

import argparse
import hashlib
import zipfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
DEFAULT_OUTPUT = ROOT.parent / "alphasun_ip2region.zip"

REQUIRED_FRONTMATTER = (
    "name", "display_name", "display_name_en", "description",
    "description_zh", "description_en", "version", "author",
)
REQUIRED_FILES = (
    "SKILL.md",
    "scripts/ip_query.py", "scripts/threat_store.py", "scripts/region_reverse.py",
    "scripts/ip_calc.py", "scripts/dns_resolve.py",
    "scripts/update.py",
    "scripts/threat_update.py", "scripts/selftest.py",
    "scripts/ip2region_util.py", "scripts/ip2region_searcher.py",
    "references/technical.md",
    "data/ip2region_v4.xdb", "data/ip2region_v6.xdb", "data/version.json",
    "data/threat_version.json",
)
EXCLUDE_SUFFIXES = {".pyc", ".part", ".bak", ".tmp", ".zip", ".log"}
EXCLUDE_DIRS = {"__pycache__"}


def frontmatter_keys(text: str) -> set:
    """极简 frontmatter 键提取，不依赖 PyYAML。"""
    if not text.startswith("---"):
        return set()
    block = text.split("---", 2)[1]
    keys = set()
    for line in block.splitlines():
        if line and not line[0].isspace() and ":" in line:
            keys.add(line.split(":", 1)[0].strip())
    return keys


def validate_source() -> list:
    problems = []
    skill = ROOT / "SKILL.md"
    if not skill.is_file():
        problems.append("SKILL.md 缺失")
    else:
        missing = [k for k in REQUIRED_FRONTMATTER
                   if k not in frontmatter_keys(skill.read_text(encoding="utf-8"))]
        if missing:
            problems.append("frontmatter 缺字段：%s" % ", ".join(missing))
    for rel in REQUIRED_FILES:
        if not (ROOT / rel).is_file():
            problems.append("必需文件缺失：%s" % rel)
    deep = [p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*")
            if len(p.relative_to(ROOT).parts) > 2]
    if deep:
        problems.append("目录层级 > 2：%s" % ", ".join(deep[:5]))
    return problems


def collect(slim: bool) -> list:
    files = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in EXCLUDE_DIRS for part in rel.parts):
            continue
        if path.name.startswith("."):
            continue
        if path.suffix in EXCLUDE_SUFFIXES:
            continue
        if slim and (path.suffix == ".xdb" or path.name == "threat_ips.db"):
            continue
        files.append((path, rel.as_posix()))
    return files


def output_path(args) -> Path:
    if args.output:
        return Path(args.output)
    if args.wrapped:
        return DEFAULT_OUTPUT.with_name("alphasun_ip2region_wrapped.zip")
    if args.slim:
        return DEFAULT_OUTPUT.with_name("alphasun_ip2region_slim.zip")
    return DEFAULT_OUTPUT


def verify(path: Path, expect_wrapped=None, expect_slim=None) -> int:
    path = Path(path)
    if not path.is_file():
        print("包不存在：%s" % path)
        return 1
    problems = []
    print("安装包：%s" % path)
    print("大小：%.2f MB" % (path.stat().st_size / 1048576))

    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        if "SKILL.md" in names:
            prefix, layout, wrapped = "", "根布局", False
        elif (ROOT.name + "/SKILL.md") in names:
            prefix, layout, wrapped = ROOT.name + "/", "包裹布局", True
        else:
            print("未找到 SKILL.md，无法识别布局")
            return 1

        text = zf.read(prefix + "SKILL.md").decode("utf-8")
        missing = [k for k in REQUIRED_FRONTMATTER if k not in frontmatter_keys(text)]
        if missing:
            problems.append("包内 frontmatter 缺字段：%s" % ", ".join(missing))

        deep = []
        for name in names:
            rel = name[len(prefix):] if prefix and name.startswith(prefix) else name
            if rel and len(Path(rel).parts) > 2:
                deep.append(name)
        if deep:
            problems.append("包内层级 > 2：%s" % ", ".join(deep[:5]))

        xdbs = [n for n in names if n.endswith(".xdb")]
        slim = not xdbs
        print("布局：%s%s" % (layout, " · 瘦身（不含 xdb）" if slim else " · 全量"))
        print("包内文件（%d 项）：" % len(names))
        for name in names:
            print("   ", name)
        for name in xdbs:
            digest = hashlib.sha256(zf.read(name)).hexdigest()
            print("    SHA256 %s = %s" % (name, digest))

        if expect_wrapped is not None and wrapped != expect_wrapped:
            problems.append("布局与预期不符")
        if expect_slim is not None and slim != expect_slim:
            problems.append("瘦身标志与预期不符")
        if not slim and len(xdbs) != 2:
            problems.append("离线库数量异常：%d（期望 2）" % len(xdbs))

    if problems:
        print("\n校验未通过：")
        for item in problems:
            print("  -", item)
        return 1
    print("\n校验通过：布局、必填字段、层级、离线库完整性均符合预期。")
    return 0


def build(args) -> int:
    problems = validate_source()
    if problems:
        print("打包前校验未通过：")
        for item in problems:
            print("  -", item)
        return 1

    files = collect(args.slim)
    prefix = (ROOT.name + "/") if args.wrapped else ""
    out = output_path(args)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path, rel in files:
            zf.write(path, prefix + rel)
    print("已生成安装包，包含 %d 个文件。" % len(files))
    return verify(out, expect_wrapped=args.wrapped, expect_slim=args.slim)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="pack.py",
        description="alphasun_ip2region 技能安装包构建与校验",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例（从技能根目录执行）：\n"
            "  python scripts/pack.py             # 根布局 + 全量离线库\n"
            "  python scripts/pack.py --wrapped   # 官方图示的包裹布局\n"
            "  python scripts/pack.py --slim      # 瘦身包（首次运行需联网拉数据）\n"
            "  python scripts/pack.py --verify    # 校验已有包\n"
        ),
    )
    parser.add_argument("--wrapped", action="store_true", help="使用 {skill-name}/ 包裹布局")
    parser.add_argument("--slim", action="store_true", help="排除 46 MB xdb")
    parser.add_argument("--verify", action="store_true", help="只校验已有包，不重新构建")
    parser.add_argument("--output", help="自定义输出路径")
    args = parser.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    target = Path(args.output) if args.output else DEFAULT_OUTPUT
    if args.verify:
        return verify(target)
    return build(args)


if __name__ == "__main__":
    raise SystemExit(main())
