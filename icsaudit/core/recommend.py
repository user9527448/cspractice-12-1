"""补偿措施建议与回算。

给出建议不难，难的是给出"加了这条措施，分数会变成多少"。
这里用回算实现：把措施声明的 lift 逐项套到当前分上取 max，再重算维度分与总分。
"""

from __future__ import annotations

from .. import config
from .model import ProtocolReport


def measures_for(proto: str) -> list[dict]:
    out = []
    for m in config.compensations()["measures"]:
        if proto in (m.get("applies_to") or []):
            out.append(m)
    return out


def _recompute(report: ProtocolReport, lifted: dict[str, int], weights: dict[str, float]) -> dict:
    dim_scores: dict[str, float] = {}
    for dim in report.dimensions:
        vals = [max(lifted.get(i.id, i.score), i.score) for i in dim.items]
        dim_scores[dim.id] = 25.0 * sum(vals) / len(vals) if vals else 0.0
    total = sum(weights.get(d, 0.0) * v for d, v in dim_scores.items())
    return {"dims": dim_scores, "total": total}


def uplift(report: ProtocolReport, measure_ids: list[str], weights: dict[str, float]) -> dict:
    """计算应用一组措施后的有效分。"""
    all_measures = {m["id"]: m for m in config.compensations()["measures"]}
    lifted: dict[str, int] = {}
    applied: list[dict] = []

    for mid in measure_ids:
        m = all_measures.get(mid)
        if not m:
            continue
        if report.key not in (m.get("applies_to") or []):
            continue
        applied.append(m)
        for iid, target in (m.get("lift") or {}).items():
            lifted[iid] = max(lifted.get(iid, 0), int(target))

    after = _recompute(report, lifted, weights)
    gained = {k: v for k, v in lifted.items()
              if v > max((i.score for i in report.all_items() if i.id == k), default=0)}

    return {
        "protocol": report.key,
        "before": round(report.total, 2),
        "after": round(after["total"], 2),
        "delta": round(after["total"] - report.total, 2),
        "before_dims": {d.id: round(d.score, 2) for d in report.dimensions},
        "after_dims": {k: round(v, 2) for k, v in after["dims"].items()},
        "lifted_items": gained,
        "measures": [
            {"id": m["id"], "name": m["name"], "cost": m["cost"],
             "basis": m.get("basis", ""), "residual_risk": m.get("residual_risk") or []}
            for m in applied
        ],
    }


def suggest(report: ProtocolReport, weights: dict[str, float], top: int = 4) -> dict:
    """单条措施按性价比排序，并给出推荐组合。"""
    singles = []
    for m in measures_for(report.key):
        r = uplift(report, [m["id"]], weights)
        singles.append(
            {
                "id": m["id"],
                "name": m["name"],
                "cost": m["cost"],
                "effort": m.get("effort", ""),
                "delta": r["delta"],
                "after": r["after"],
                "basis": m.get("basis", ""),
                "residual_risk": m.get("residual_risk") or [],
            }
        )

    singles.sort(key=lambda s: (-s["delta"], {"低": 0, "中": 1, "中高": 2, "高": 3}.get(s["cost"], 9)))

    combo = None
    for c in config.compensations().get("combos", []):
        if report.key in _combo_scope(c):
            r = uplift(report, c["measures"], weights)
            if combo is None or r["delta"] > combo["delta"]:
                combo = {**r, "combo_id": c["id"], "combo_name": c["name"],
                         "scenario": c.get("scenario", "")}

    return {
        "protocol": report.key,
        "singles": singles[:top],
        "all_singles": singles,
        "recommended_combo": combo,
    }


def _combo_scope(combo: dict) -> set[str]:
    """组合覆盖的协议 = 其成员措施 applies_to 的交集。"""
    all_measures = {m["id"]: m for m in config.compensations()["measures"]}
    scope: set[str] | None = None
    for mid in combo["measures"]:
        m = all_measures.get(mid)
        if not m:
            continue
        s = set(m.get("applies_to") or [])
        scope = s if scope is None else (scope | s)
    return scope or set()
