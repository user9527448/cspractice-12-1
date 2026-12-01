"""评测流水线：样本 → 识别 → 特征 → 评分 → 对比。"""

from __future__ import annotations

from pathlib import Path

from .. import config
from . import adapters, detect, recommend, scoring
from . import features as feat_mod
from .model import Comparison, Frame, ProtocolReport, now_iso


def _display_name(key: str) -> str:
    return config.spec_kb()["protocols"][key]["display_name"]


def analyze_frames(frames: list[Frame], sample_files: list[str] | None = None,
                   weights: dict[str, float] | None = None) -> Comparison:
    """对已读入的帧做完整评测。"""
    ahp = scoring.ahp_weights()
    w = weights or ahp.weights

    result = detect.classify(frames)

    reports: dict[str, ProtocolReport] = {}
    for key in config.PROTOCOLS:
        f = feat_mod.build(key, result)
        n = f.get("n_frames", 0) + f.get("n_tls_frames", 0)
        reports[key] = scoring.build_report(
            key=key,
            display_name=_display_name(key),
            features=f,
            weights=w,
            has_sample=n > 0,
            frames_total=n,
        )

    ranking = sorted(
        ((k, r.total) for k, r in reports.items()), key=lambda kv: (-kv[1], kv[0])
    )
    spec_ranking = sorted(
        ((k, r.spec_total) for k, r in reports.items()), key=lambda kv: (-kv[1], kv[0])
    )

    dim_scores = {k: {d.id: d.score for d in r.dimensions} for k, r in reports.items()}
    robust = scoring.robustness(dim_scores, w)

    return Comparison(
        generated_at=now_iso(),
        reports=reports,
        weights=w,
        ahp_meta=ahp.to_dict(),
        ranking=ranking,
        spec_ranking=spec_ranking,
        robustness=robust,
        sample_files=sample_files or [],
    )


def analyze_paths(paths: list[str | Path], weights: dict[str, float] | None = None) -> Comparison:
    """从文件路径评测。"""
    frames = adapters.load_many(list(paths))
    return analyze_frames(frames, [str(p) for p in paths], weights)


def suggestions(cmp: Comparison) -> dict[str, dict]:
    """为每个协议生成补偿建议。"""
    return {k: recommend.suggest(r, cmp.weights) for k, r in cmp.reports.items()}


def parse_single(payload_hex: str) -> dict:
    """单帧速判：机考只给几帧裸报文时用这个。"""
    from . import adapters as ad

    payload = ad._parse_hex_blob(payload_hex)  # noqa: SLF001 - 同包内部复用
    if not payload:
        raise ValueError("无法解析十六进制内容")

    det = detect.detect_payload(payload)
    out: dict = {
        "length": len(payload),
        "hex": payload.hex(" ").upper(),
        "protocol": det.protocol,
        "confidence": round(det.confidence, 3),
        "reason": det.reason,
        "scores": {k: round(v, 2) for k, v in det.scores.items()},
        "fields": None,
        "error": None,
    }
    if det.protocol:
        try:
            out["fields"] = detect.PARSERS[det.protocol](payload)
        except Exception as exc:  # noqa: BLE001
            out["error"] = f"{type(exc).__name__}: {exc}"
    return out
