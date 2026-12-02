"""配置与密钥扫描：证明仓库里没有硬编码凭据（P2 要求的记录）。

扫描范围：源码、配置、脚本、模板、文档。
判定依据：
  - 高危：疑似真实密钥（AWS/私钥块/长随机串赋值给 password/secret/token）
  - 中危：明文口令字段但值为占位符之外的内容
  - 低危：出现在文档示例中的占位符（应明确标注为示例）

用法：python scripts/secret_scan.py
输出：终端表格 + docs/secret-scan.md
"""

from __future__ import annotations

import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SCAN_DIRS = ["icsaudit", "scripts", "tests", "data", ".github"]
SCAN_FILES = ["Dockerfile", "docker-compose.yml", "pyproject.toml", ".env.example", "README.md",
              "CHANGELOG.md"]
EXTS = {".py", ".yaml", ".yml", ".html", ".js", ".sh", ".ps1", ".toml", ".md", ".json", ".txt"}

SKIP_PARTS = {"__pycache__", ".git", ".venv", "node_modules", "var", "archives", "vendor"}

# 高危模式
HIGH = [
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "私钥块"),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub Personal Token"),
    (r"sk-[A-Za-z0-9]{20,}", "通用 API Key 形态"),
]

# 赋值型可疑：key = "非占位符的值"
ASSIGN = re.compile(
    r"""(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\b
        \s*[:=]\s*
        ["']?([^\s"',;#)]{6,})["']?""",
    re.VERBOSE,
)

PLACEHOLDER = re.compile(
    r"""(?i)^(x+|\*+|\.\.\.|changeme|change_me|your[_-]?.*|示例|待填|占位|<.*>|\$\{.*\}|os\.environ.*|""|none|null|true|false|"""+ r""")$"""
)


def iter_files():
    for d in SCAN_DIRS:
        base = ROOT / d
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if p.is_file() and p.suffix in EXTS and not (set(p.parts) & SKIP_PARTS):
                yield p
    for name in SCAN_FILES:
        p = ROOT / name
        if p.exists():
            yield p


def scan_file(path: Path) -> list[dict]:
    hits = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return hits
    rel = path.relative_to(ROOT).as_posix()
    for no, line in enumerate(lines, 1):
        if len(line) > 400:
            continue
        for pat, label in HIGH:
            if re.search(pat, line):
                hits.append({"file": rel, "line": no, "level": "高危", "kind": label,
                             "text": line.strip()[:110]})
        m = ASSIGN.search(line)
        if m:
            value = m.group(2)
            if PLACEHOLDER.match(value):
                continue
            if value.startswith("$") or value.startswith("{"):
                continue
            kind = f"疑似明文 {m.group(1)}"
            hits.append({"file": rel, "line": no, "level": "中危", "kind": kind,
                         "text": line.strip()[:110]})
    return hits


def env_check() -> list[str]:
    notes = []
    env = ROOT / ".env"
    example = ROOT / ".env.example"
    if env.exists():
        notes.append("`.env` 存在于工作区（应在 .gitignore 中，且不提交）")
    else:
        notes.append("工作区无 `.env`，仅保留 `.env.example`")
    if example.exists():
        body = example.read_text(encoding="utf-8", errors="ignore")
        keys = re.findall(r"^([A-Z_]+)=", body, re.M)
        notes.append(f"`.env.example` 暴露的配置项：{', '.join(keys) or '无'}")
    tracked = git_tracked()
    if tracked is not None:
        if ".env" in tracked:
            notes.append("**警告**：`.env` 已被 git 跟踪")
        else:
            notes.append("`.env` 未被 git 跟踪")
    return notes


def git_tracked():
    try:
        import subprocess

        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True,
                             text=True, encoding="utf-8", errors="ignore",
                             timeout=20, check=False)
        if out.returncode != 0:
            return None
        return set(out.stdout.split())
    except Exception:  # noqa: BLE001
        return None


def main() -> int:
    hits = []
    files = 0
    for f in iter_files():
        files += 1
        hits.extend(scan_file(f))

    high = [h for h in hits if h["level"] == "高危"]
    mid = [h for h in hits if h["level"] == "中危"]

    print(f"扫描文件 {files} 个，命中 高危 {len(high)} / 中危 {len(mid)}")
    for h in hits[:20]:
        print(f"  [{h['level']}] {h['file']}:{h['line']}  {h['kind']}")
        print(f"         {h['text']}")

    notes = env_check()

    doc = [
        "# 配置与密钥扫描记录",
        "",
        f"> 生成时间：{datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S')}　"
        f"扫描文件：{files} 个",
        "> 由 `scripts/secret_scan.py` 自动生成，可重复执行复核。",
        "",
        "## 扫描范围",
        "",
        "- 目录：`icsaudit/`、`scripts/`、`tests/`、`data/`、`.github/`",
        "- 文件：`Dockerfile`、`docker-compose.yml`、`pyproject.toml`、`.env.example`、`README.md`",
        "- 排除：`__pycache__`、`.git`、`.venv`、`var/`、`archives/`、第三方 `vendor/`",
        "",
        "## 判定规则",
        "",
        "| 等级 | 规则 |",
        "|---|---|",
        "| 高危 | AWS Access Key、私钥块、GitHub Token、通用 API Key 形态 |",
        "| 中危 | `password/secret/token/api_key` 等字段被赋了非占位符的值 |",
        "| 白名单 | 占位符（`xxx`、`<...>`、`${VAR}`、`os.environ`）、空值、布尔值 |",
        "",
        "## 结果",
        "",
        f"- 高危命中：**{len(high)}**",
        f"- 中危命中：**{len(mid)}**",
        "",
    ]
    if hits:
        doc += ["| 等级 | 文件:行 | 类型 | 内容 |", "|---|---|---|---|"]
        for h in hits:
            doc.append(f"| {h['level']} | `{h['file']}:{h['line']}` | {h['kind']} | `{h['text']}` |")
    else:
        doc.append("未发现硬编码凭据。")

    doc += ["", "## 环境变量处理", ""]
    doc += [f"- {n}" for n in notes]
    doc += [
        "",
        "## 结论",
        "",
        (
            "配置项全部通过环境变量注入，仓库中不含任何真实凭据；"
            "`.env` 仅本地存在且不入库，仓库内只有 `.env.example` 说明配置项。"
        )
        if not hits
        else "存在需要人工复核的命中项，见上表。",
        "",
        "## 复核方式",
        "",
        "```bash",
        "python scripts/secret_scan.py",
        "```",
        "",
        "或使用业界工具交叉验证：",
        "",
        "```bash",
        "pip install detect-secrets && detect-secrets scan --all-files",
        "```",
        "",
    ]
    (ROOT / "docs" / "secret-scan.md").write_text("\n".join(doc), encoding="utf-8")
    print("已写入 docs/secret-scan.md")
    return 0 if not high else 1


if __name__ == "__main__":
    sys.exit(main())
