"""评测流水线：样本 → 识别 → 特征 → 评分 → 对比。"""

from __future__ import annotations

from pathlib import Path

from .. import config
from . import adapters, detect, generic, profile, recommend, scoring, session
from . import features as feat_mod
from .model import Comparison, Frame, ProtocolReport, now_iso


def _display_name(key: str) -> str:
    prof = profile.by_id().get(key)
    if prof:
        return prof.name
    return (config.spec_kb().get("protocols", {}).get(key) or {}).get("display_name", key)


def analyze_frames(frames: list[Frame], sample_files: list[str] | None = None,
                   weights: dict[str, float] | None = None) -> Comparison:
    """对已读入的帧做完整评测。"""
    ahp = scoring.ahp_weights()
    w = weights or ahp.weights

    result = detect.classify(frames)

    # 协议清单来自画像文件，不写死在代码里——加协议只改 YAML
    reports: dict[str, ProtocolReport] = {}
    for prof in profile.load():
        f = feat_mod.build(prof.id, result)
        n = f.get("n_frames", 0) + f.get("n_tls_frames", 0)
        reports[prof.id] = scoring.build_report(
            key=prof.id,
            display_name=prof.name,
            features=f,
            weights=w,
            has_sample=n > 0,
            frames_total=n,
        )

    # 完全认不出的流量：仍然出报告，只是只能给结构层可测的几项
    recognized = sum(
        len(v) for v in result.by_protocol.values()
    ) + sum(len(v) for v in result.raw_protocols.values())
    if len(result.unknown) >= 5 and len(result.unknown) >= recognized:
        feats = generic.infer(result.unknown)
        reports["unknown"] = scoring.build_report(
            key="unknown",
            display_name="未识别协议",
            features=feats,
            weights=w,
            has_sample=True,
            frames_total=len(result.unknown),
        )

    # 只排本次真正提供了样本的协议；没样本的按规范基线算出来但混进排名会误导。
    # "未识别协议"是诊断桶，不是被测对象——把它和真实协议并列排名会得出
    # "BACnet 领先未识别协议 0.0 分"这种荒谬结论。
    # 只排本次真正观测到的协议。绝不能"没识别出来就退回全部画像"——
    # 那样会把从未观测过的协议按规范基线算出分数并列进排名，
    # 用户看到的是"上传一份样本却出现八个协议的评分"，且那些判断毫无观测依据。
    ranked = [
        k for k, r in reports.items() if r.frames_total > 0 and k != "unknown"
    ]
    ranking = sorted(
        ((k, reports[k].total) for k in ranked),
        key=lambda kv: (kv[1] is None, -(kv[1] or 0.0), kv[0]),
    )
    spec_ranking = sorted(
        ((k, reports[k].spec_total) for k in ranked),
        key=lambda kv: (kv[1] is None, -(kv[1] or 0.0), kv[0]),
    )

    dim_scores = {k: {d.id: d.score for d in reports[k].dimensions} for k in ranked}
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
    # 先做 TCP 会话重组：把跨段载荷拼回完整 PDU，避免半帧被误判成别的协议
    frames = session.reassemble(frames)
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
