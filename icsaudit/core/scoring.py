"""评分合成层：AHP 权重、维度分、综合分、置信度、排名稳健性。

刻意保持"可手算"：
  维度分 D = 25 × (三项均值)        —— 因为 s∈[0,4]，25×4=100
  综合分 S = Σ W_k · D_k
一支笔一张纸能把任何一份报告复现出来，这是答辩与断网机考的底气。
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from .. import config
from .model import DimensionResult, ItemResult, ProtocolReport
from .rubric import iter_items, score_items, spec_score


@dataclass(slots=True)
class AhpResult:
    weights: dict[str, float]
    lambda_max: float
    ci: float
    cr: float
    consistent: bool
    matrix: list[list[float]]

    def to_dict(self) -> dict:
        return {
            "weights": {k: round(v, 4) for k, v in self.weights.items()},
            "lambda_max": round(self.lambda_max, 6),
            "ci": round(self.ci, 6),
            "cr": round(self.cr, 6),
            "consistent": self.consistent,
        }


def ahp_weights(matrix: list[list[float]] | None = None) -> AhpResult:
    """幂迭代求主特征向量，并用 CR 检验一致性。"""
    cfg = config.ahp()
    m = matrix or cfg["matrix"]
    criteria = cfg["criteria"]
    n = len(m)

    w = [1.0 / n] * n
    for _ in range(500):
        nw = [sum(m[i][j] * w[j] for j in range(n)) for i in range(n)]
        total = sum(nw)
        nw = [v / total for v in nw]
        if max(abs(a - b) for a, b in zip(nw, w, strict=False)) < 1e-12:
            w = nw
            break
        w = nw

    aw = [sum(m[i][j] * w[j] for j in range(n)) for i in range(n)]
    lambda_max = sum(aw[i] / w[i] for i in range(n)) / n
    ci = (lambda_max - n) / (n - 1) if n > 1 else 0.0
    ri = float(cfg["ri_table"].get(str(n), 1.0))
    cr = ci / ri if ri else 0.0

    return AhpResult(
        weights={criteria[i]: w[i] for i in range(n)},
        lambda_max=lambda_max,
        ci=ci,
        cr=cr,
        consistent=cr < 0.1,
        matrix=m,
    )


def dimension_score(items: list[ItemResult]) -> float:
    if not items:
        return 0.0
    return 25.0 * sum(i.score for i in items) / len(items)


def dimension_confidence(items: list[ItemResult]) -> float:
    if not items:
        return 0.0
    return sum(i.confidence for i in items) / len(items)


def weighted_total(dim_scores: dict[str, float], weights: dict[str, float]) -> float:
    return sum(weights.get(k, 0.0) * v for k, v in dim_scores.items())


def build_report(
    key: str,
    display_name: str,
    features: dict,
    weights: dict[str, float],
    has_sample: bool,
    frames_total: int,
) -> ProtocolReport:
    """组装单个协议的完整评分报告。"""
    items = score_items(key, features, has_sample)

    dims: list[DimensionResult] = []
    for dim in config.rubric()["dimensions"]:
        d_items = [i for i in items if i.dimension == dim["id"]]
        dims.append(
            DimensionResult(
                id=dim["id"],
                name=dim["name"],
                weight=weights.get(dim["id"], 0.0),
                score=dimension_score(d_items),
                confidence=dimension_confidence(d_items),
                items=d_items,
            )
        )

    dim_scores = {d.id: d.score for d in dims}
    total = weighted_total(dim_scores, weights)
    conf = sum(weights.get(d.id, 0.0) * d.confidence for d in dims)

    # 纯规范基线分（对照用：若完全不做样本实测，得分会是多少）
    spec_by_dim: dict[str, float] = {d["id"]: 0.0 for d in config.rubric()["dimensions"]}
    counts: dict[str, int] = {k: 0 for k in spec_by_dim}
    for dim, item in iter_items():
        s, _ = spec_score(key, item["id"])
        spec_by_dim[dim["id"]] += s
        counts[dim["id"]] += 1
    spec_dim = {k: 25.0 * v / counts[k] for k, v in spec_by_dim.items() if counts[k]}
    spec_total = weighted_total(spec_dim, weights)

    notes: list[str] = []
    if not has_sample:
        notes.append("未提供该协议样本，全部指标按规范基线计分，置信度参照规范判定。")
    low = [i.id for i in items if i.basis == "sample" and i.confidence < 0.4]
    if low:
        notes.append(f"低置信指标：{'、'.join(low)}（证据条数不足，结论谨慎）。")

    return ProtocolReport(
        key=key,
        display_name=display_name,
        frames_total=frames_total,
        frames_decoded=int(features.get("n_decoded", 0)),
        dimensions=dims,
        total=total,
        spec_total=spec_total,
        confidence=conf,
        features=features,
        notes=notes,
    )


# ------------------------------------------------------------------ 排名稳健性


def kendall_tau(a: list[str], b: list[str]) -> float:
    """两序的 Kendall τ（无并列）。"""
    n = len(a)
    if n < 2:
        return 1.0
    ra = {k: i for i, k in enumerate(a)}
    rb = {k: i for i, k in enumerate(b)}
    conc = disc = 0
    for i in range(n):
        for j in range(i + 1, n):
            x, y = a[i], a[j]
            if x not in rb or y not in rb:
                continue
            d1 = ra[x] - ra[y]
            d2 = rb[x] - rb[y]
            if d1 * d2 > 0:
                conc += 1
            elif d1 * d2 < 0:
                disc += 1
    denom = n * (n - 1) / 2
    return (conc - disc) / denom if denom else 1.0


def robustness(
    dim_scores: dict[str, dict[str, float]],
    base_weights: dict[str, float],
    runs: int = 1000,
    pct: float = 0.20,
    seed: int = 20261209,
) -> dict:
    """权重 ±pct 扰动下的排名稳定性。"""
    keys = list(dim_scores)
    if len(keys) < 2:
        return {
            "runs": runs,
            "perturb_pct": pct,
            "identical_rate": 1.0,
            "mean_kendall_tau": 1.0,
            "note": "协议数不足 2，无法评估排名稳健性",
        }

    base_totals = {k: sum(base_weights[d] * dim_scores[k][d] for d in dim_scores[k]) for k in keys}
    base_order = sorted(keys, key=lambda k: -base_totals[k])

    rng = random.Random(seed)
    identical = 0
    taus: list[float] = []
    flips: dict[str, int] = {k: 0 for k in keys}

    for _ in range(runs):
        w = {d: base_weights[d] * rng.uniform(1 - pct, 1 + pct) for d in base_weights}
        s = sum(w.values())
        w = {d: v / s for d, v in w.items()}
        totals = {k: sum(w[d] * dim_scores[k][d] for d in dim_scores[k]) for k in keys}
        order = sorted(keys, key=lambda k: -totals[k])
        if order == base_order:
            identical += 1
        for rank, k in enumerate(order):
            if base_order[rank] != k:
                flips[k] += 1
        taus.append(kendall_tau(base_order, order))

    return {
        "runs": runs,
        "perturb_pct": pct,
        "identical_rate": round(identical / runs, 4),
        "mean_kendall_tau": round(sum(taus) / len(taus), 4),
        "flip_counts": flips,
        "base_order": base_order,
        "note": "identical_rate 为 1000 次权重扰动中排名完全不变的比例",
    }
