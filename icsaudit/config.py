"""配置与数据装载。

所有评分规则、规范基线、权重、补偿措施都在 data/*.yaml，代码里不硬编码任何分数。
这样做的目的：报告可以直接附上 YAML 作为指标全表，改阈值也不必改代码。
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

import yaml

# 仓库根目录（icsaudit/ 的上一级）
ROOT = Path(__file__).resolve().parent.parent


def _resolve_dir(env_key: str, *candidates: Path) -> Path:
    """目录解析：环境变量优先，否则按候选顺序取第一个存在的。

    需要这个是因为安装方式会影响"相对路径"的含义：
      - 源码 / pip install -e .  → ROOT 就是仓库根目录，data/ 在它下面
      - pip install . 进 site-packages → ROOT 变成 site-packages，data/ 不在了
      - Docker 镜像 → 由 ICSAUDIT_DATA_DIR 显式指定 /app/data
    盲测部署时如果这里找不到文件，整个工具直接起不来，所以必须兜住。
    """
    env = os.environ.get(env_key)
    if env:
        p = Path(env)
        if not p.exists():
            raise FileNotFoundError(f"{env_key}={env} 指向的目录不存在")
        return p
    for c in candidates:
        if c.exists():
            return c
    return candidates[0]


DATA_DIR = _resolve_dir(
    "ICSAUDIT_DATA_DIR",
    ROOT / "data",
    Path.cwd() / "data",
    Path(__file__).resolve().parent / "data",
)


def samples_dir() -> Path:
    """内置样本目录，供"快速评测"一键载入。"""
    return _resolve_dir(
        "ICSAUDIT_SAMPLES_DIR",
        ROOT / "samples",
        Path.cwd() / "samples",
    )


def preset_samples() -> list[Path]:
    """三个协议各取一份正常样本，用于一键演示。"""
    d = samples_dir()
    out = []
    for name in ("modbus_normal.pcap", "s7comm_normal.pcap", "iec104_normal.pcap"):
        p = d / name
        if p.exists():
            out.append(p)
    return out

PROTOCOLS = ("modbus", "s7comm", "iec104")

PROTOCOL_PORTS = {
    502: "modbus",
    102: "s7comm",
    2404: "iec104",
}


def _load(name: str) -> dict:
    path = DATA_DIR / name
    if not path.exists():
        raise FileNotFoundError(f"数据文件缺失：{path}")
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@lru_cache(maxsize=1)
def rubric() -> dict:
    return _load("rubric.yaml")


@lru_cache(maxsize=1)
def spec_kb() -> dict:
    return _load("spec_kb.yaml")


@lru_cache(maxsize=1)
def ahp() -> dict:
    return _load("ahp.yaml")


@lru_cache(maxsize=1)
def compensations() -> dict:
    return _load("compensations.yaml")


@lru_cache(maxsize=1)
def protocols() -> dict:
    """协议画像（识别规则 + 解析器绑定）。新增协议改这里，不改代码。"""
    return _load("protocols.yaml")


def app_port() -> int:
    """部署端口，默认 1793（学号后四位）。"""
    return int(os.environ.get("APP_PORT", "1793"))


def app_inner_port() -> int:
    return int(os.environ.get("APP_INNER_PORT", "8000"))


def max_upload_mb() -> int:
    return int(os.environ.get("MAX_UPLOAD_MB", "50"))
