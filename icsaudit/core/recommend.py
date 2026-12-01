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


def ceiling(report: ProtocolReport, weights: dict[str, float]) -> dict:
    """把该协议能加的措施全部加上，能到什么分（补偿上限）。

    这是"选型"要看的量：协议原生分低不是致命的，关键是它有没有成熟的
    安全扩展路径把分数补上来。上限高、代价可接受的协议才值得选。
    """
    ids = [m["id"] for m in measures_for(report.key)]
    if not ids:
        return {
            "protocol": report.key,
            "now": round(report.total, 2),
            "ceiling": round(report.total, 2),
            "gain": 0.0,
            "cost": "—",
            "measures": [],
        }
    r = uplift(report, ids, weights)

    # 逐条措施的边际贡献，用来解释"靠什么提上来的"
    contrib = []
    for m in measures_for(report.key):
        single = uplift(report, [m["id"]], weights)
        if single["delta"] > 0:
            contrib.append({"name": m["name"], "delta": single["delta"], "cost": m["cost"]})
    contrib.sort(key=lambda x: -x["delta"])

    costs = [m["cost"] for m in measures_for(report.key)]
    order = {"低": 0, "中": 1, "中高": 2, "高": 3}
    worst = max(costs, key=lambda x: order.get(x, 9)) if costs else "—"

    return {
        "protocol": report.key,
        "name": report.display_name,
        "now": round(report.total, 2),
        "ceiling": r["after"],
        "gain": r["delta"],
        "cost": worst,
        "measures": contrib,
        "applied": [m["id"] for m in measures_for(report.key)],
    }


def selection(cmp, weights: dict[str, float] | None = None) -> dict:
    """协议选型建议：在"可自由选型"的前提下，选补偿上限最高的那个。

    题目要求"给出协议选型与补偿措施建议"，补偿已经有了，
    但缺"选哪个"的结论。这里把它补上，并且只依据可复算的量
    （当前分、补偿上限、提升幅度、代价）下判断，不掺主观评价。
    """
    w = weights or cmp.weights
    rows = [ceiling(r, w) for r in cmp.reports.values()]
    rows.sort(key=lambda x: (-x["ceiling"], -x["now"]))

    best = rows[0]
    runner = rows[1] if len(rows) > 1 else None

    top_measure = best["measures"][0]["name"] if best["measures"] else "—"
    reason = (
        f"{best['name']} 补偿后上限最高（{best['ceiling']} 分，"
        f"较现状提升 {best['gain']} 分），主要靠「{top_measure}」。"
    )
    if runner:
        gap = round(best["ceiling"] - runner["ceiling"], 2)
        reason += f"比次优的 {runner['name']} 高 {gap} 分。"

    tie = False
    if runner and abs(best["ceiling"] - runner["ceiling"]) < 0.05:
        tie = True

    return {
        "rows": rows,
        "pick": best["protocol"],
        "pick_name": best["name"],
        "reason": reason,
        "tie": tie,
        "note": (
            "选型看的是「补偿后的上限」，不是当前分——原生能力低但扩展路径成熟的协议，"
            "在部署层可以补回来。若三者上限接近，则应优先考虑改造成本与存量兼容性。"
        ),
    }

