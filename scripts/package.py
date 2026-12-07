"""打包提交物：把源码与文档压成一个 zip，按任务书命名规范。

任务书要求：
  - 提交两个文件：① 设计报告（word）② 其余全部材料的 zip
  - 命名：学号＋姓名 实践题目.docx / .zip
  - zip 内应含：操作说明文档、源代码、答辩视频等

用法：
  python scripts/package.py --sid 20221234 --name 赵钱孙
  python scripts/package.py --sid 20221234 --name 赵钱孙 --with-video dist/演示.mp4
"""

from __future__ import annotations

import argparse
import fnmatch
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOPIC = "工控协议安全性测评指标体系与多协议对比"

# 打进包里的目录与文件（相对仓库根）
INCLUDE_DIRS = ["icsaudit", "scripts", "tests", "data", "samples", ".github", "docs"]
INCLUDE_FILES = [
    "README.md", "CHANGELOG.md", "Dockerfile", "docker-compose.yml",
    "pyproject.toml", ".env.example", ".gitignore", ".gitattributes",
]

# 排除：缓存、虚拟环境、运行产物、体积大的中间文件
EXCLUDE_DIRS = {"__pycache__", ".git", ".venv", "var", "archives", "node_modules", ".pytest_cache",
                ".ruff_cache", "dist", ".mypy_cache"}
EXCLUDE_FILES = ["*.pyc", "*.pyo", "*.log", ".env", "*.tmp"]


def _skip(path: Path) -> bool:
    if any(part in EXCLUDE_DIRS for part in path.parts):
        return True
    return any(fnmatch.fnmatch(path.name, pat) for pat in EXCLUDE_FILES)


def collect() -> list[Path]:
    files: list[Path] = []
    for d in INCLUDE_DIRS:
        base = ROOT / d
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if not p.is_file():
                continue
            rel = p.relative_to(ROOT)
            if _skip(rel):
                continue
            if p.name.startswith("课程设计报告"):
                continue  # 报告 docx 单独提交，不重复打包
            files.append(p)
    for name in INCLUDE_FILES:
        p = ROOT / name
        if p.exists():
            files.append(p)
    return sorted(files)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sid", required=True, help="学号")
    ap.add_argument("--name", required=True, help="姓名")
    ap.add_argument("--out-dir", default=str(ROOT / "dist"))
    ap.add_argument("--with-video", default="", help="演示视频路径，可选")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{args.sid}{args.name} {TOPIC}"
    zip_path = out_dir / f"{stem}.zip"

    files = collect()
    total = sum(f.stat().st_size for f in files)
    print(f"待打包 {len(files)} 个文件，共 {total / 1024 / 1024:.1f} MB")

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in files:
            zf.write(f, Path(stem) / f.relative_to(ROOT))
        if args.with_video:
            v = Path(args.with_video)
            if v.exists():
                zf.write(v, Path(stem) / "演示视频" / v.name)
                print(f"已并入视频：{v.name}")
            else:
                print(f"[警告] 视频不存在，跳过：{v}")

        # 说明文件放在根，方便评审第一眼看到
        readme = (
            f"提交人：{args.sid} {args.name}\n"
            f"题目：{TOPIC}\n"
            f"打包时间：{datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            "本包含：\n"
            "  icsaudit/     产品源码（FastAPI + 解析器 + 靶场）\n"
            "  tests/        单元与端到端测试\n"
            "  data/         指标、规程、协议画像、场景与用例（全部 YAML）\n"
            "  samples/      合成样本与真实抓包\n"
            "  scripts/      安装、基准、密钥扫描、打包、报告生成\n"
            "  docs/         用户手册、设计说明书、接口文档、部署说明、"
            "台账、纠错报告、选型对比、课程设计报告（Word）\n\n"
            "快速开始：见 README.md 第 3 节；或直接 bash scripts/install.sh\n"
        )
        zf.writestr(f"{stem}/提交说明.txt", readme)

    size = zip_path.stat().st_size / 1024 / 1024
    print(f"已生成：{zip_path}  ({size:.1f} MB)")
    print("提示：设计报告 docx 需单独提交，不在此包内。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
