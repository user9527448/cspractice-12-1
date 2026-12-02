"""数据模型。"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(slots=True)
class Frame:
    """一条网络帧的归一化表示。"""

    no: int
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    payload: bytes
    transport: str = "tcp"
    orig_len: int = 0
    # TCP 序号：会话重组与流量重放都要用
    seq: int = 0
    ack: int = 0
    flags: str = ""


@dataclass(slots=True)
class ParsedFrame:
    """解析结果。fields 为空且 error 非空表示解析失败。"""

    frame: Frame
    protocol: str | None
    fields: dict = field(default_factory=dict)
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and bool(self.fields)


@dataclass(slots=True)
class ItemResult:
    id: str
    dimension: str
    name: str
    spec_score: int | None
    observed_score: int | None
    score: int | None
    basis: str  # "sample" | "spec" | "unknown"
    confidence: float
    evidence: list[str] = field(default_factory=list)
    rationale: str = ""
    anchor: dict = field(default_factory=dict)

    @property
    def known(self) -> bool:
        return self.score is not None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "dimension": self.dimension,
            "name": self.name,
            "spec_score": self.spec_score,
            "observed_score": self.observed_score,
            "score": self.score,
            "basis": self.basis,
            "confidence": round(self.confidence, 3),
            "evidence": self.evidence,
            "rationale": self.rationale,
        }


@dataclass(slots=True)
class DimensionResult:
    id: str
    name: str
    weight: float
    score: float | None  # 0-100；该维度无可评项时为 None
    confidence: float
    items: list[ItemResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "weight": round(self.weight, 4),
            "score": round(self.score, 2) if self.score is not None else None,
            "confidence": round(self.confidence, 3),
            "items": [i.to_dict() for i in self.items],
        }


@dataclass(slots=True)
class ProtocolReport:
    key: str
    display_name: str
    frames_total: int
    frames_decoded: int
    dimensions: list[DimensionResult] = field(default_factory=list)
    total: float = 0.0
    spec_total: float = 0.0
    confidence: float = 0.0
    coverage: float = 1.0
    known_items: int = 12
    features: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    @property
    def decode_rate(self) -> float:
        return 0.0 if self.frames_total == 0 else self.frames_decoded / self.frames_total

    def all_items(self) -> list[ItemResult]:
        return [i for d in self.dimensions for i in d.items]

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "display_name": self.display_name,
            "frames_total": self.frames_total,
            "frames_decoded": self.frames_decoded,
            "decode_rate": round(self.decode_rate, 4),
            "total": round(self.total, 2),
            "spec_total": round(self.spec_total, 2),
            "confidence": round(self.confidence, 3),
            "coverage": round(self.coverage, 4),
            "known_items": self.known_items,
            "dimensions": [d.to_dict() for d in self.dimensions],
            "notes": self.notes,
        }


@dataclass(slots=True)
class Comparison:
    generated_at: str
    reports: dict[str, ProtocolReport]
    weights: dict[str, float]
    ahp_meta: dict
    ranking: list[tuple[str, float]]
    spec_ranking: list[tuple[str, float]]
    robustness: dict
    sample_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "generated_at": self.generated_at,
            "weights": {k: round(v, 4) for k, v in self.weights.items()},
            "ahp": self.ahp_meta,
            "ranking": [{"key": k, "score": round(s, 2)} for k, s in self.ranking],
            "spec_ranking": [{"key": k, "score": round(s, 2)} for k, s in self.spec_ranking],
            "robustness": self.robustness,
            "sample_files": self.sample_files,
            "protocols": {k: v.to_dict() for k, v in self.reports.items()},
        }


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")
