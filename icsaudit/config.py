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
DATA_DIR = Path(os.environ.get("ICSAUDIT_DATA_DIR", ROOT / "data"))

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


def app_port() -> int:
    """部署端口，默认 1793（学号后四位）。"""
    return int(os.environ.get("APP_PORT", "1793"))


def app_inner_port() -> int:
    return int(os.environ.get("APP_INNER_PORT", "8000"))


def max_upload_mb() -> int:
    return int(os.environ.get("MAX_UPLOAD_MB", "50"))
