"""报告的对比视图数据。

面向读者的组织方式（而不是数据表形式）：
  一句话结论 → 三张协议卡 → 三条关键发现 → 四维解读 → 逐项问答卡 → 改进建议

每个指标渲染成一句"判定问题"，三协议各给一行"四格评分点 + 一句话答案"。
答案取自分档锚点，因此永远与得分一致，不会自相矛盾。
"""

from __future__ import annotations

from .. import config
from . import copy as c
from .charts import PROTOCOL_COLORS

DIMS = [("A", "认证"), ("E", "加密"), ("I", "完整性"), ("L", "可审计")]
TIE_EPS = 0.05


def _short_name(key: str, fallback: str) -> str:
    try:
        return config.spec_kb()["protocols"][key].get("short") or fallback
    except (KeyError, TypeError):  # pragma: no cover
        return fallback


def _cls(score: int | None) -> str:
    """分数档位的 CSS 类。None 表示该项不可评，单列一个类，避免与 0 分混淆。"""
    if score is None:
        return "s-none"
    return f"s{max(0, min(4, int(score)))}"


def _row(item, proto: dict) -> dict:
    """一行 = 一个协议在该项上的表现。

    答案来源的取舍：锚点是"分档标准"，对三协议用同一套文字，会出现
    "S7 明明 1 分、却显示 0 分那一档的描述"的情况；而 rationale / evidence
    是逐协议写的，能说出"它到底做到了什么"。所以行内用后者，
    锚点作为"本档判定标准"放进展开面板，供细究。
    """
    level_text, _ = c.answer_for(item.anchor or {}, item.score)
    if item.basis == "sample" and item.evidence:
        full = item.evidence[0]
    elif item.rationale:
        full = item.rationale
    elif item.evidence:
        full = item.evidence[0]
    else:  # pragma: no cover
        full = level_text

    return {
        "key": proto["key"],
        "name": proto["name"],
        "color": proto["color"],
        "score": item.score,
        "cls": _cls(item.score),
        "pips": [i < (item.score or 0) for i in range(4)],
                "na": item.score is None,
        "answer": c.short_text(full, 30),
        "answer_full": " ".join(full.split()),
        "level_text": level_text,
        "spec": item.spec_score,
        "basis": item.basis,
        "basis_label": "实测" if item.basis == "sample" else "规范",
        "conf": round(item.confidence, 2),
        "low_conf": item.confidence < 0.4,
        "evidence": item.evidence,
        "rationale": item.rationale,
        "anchor": item.anchor,
        "next": c.next_step(item.anchor or {}, item.score),
    }


def build(cmp) -> dict:
    # 只让"有总分"的协议进入对比视图：缺能力基线且可评项为零的协议
    # 总分是 None，让它参与排名、雷达、最强维统计会把整页算崩。
    order = [k for k, total in cmp.ranking if total is not None]
    # 低覆盖协议排在后面，避免"4/12 项推断出的参考分"抢走冠军位置
    order.sort(key=lambda k: ((cmp.reports[k].coverage or 0) < 0.5,
                              -(cmp.reports[k].total or 0.0)))

    protocols = []
    for k in order:
        r = cmp.reports[k]
        dims = {d.id: (round(d.score, 1) if d.score is not None else 0.0) for d in r.dimensions}
        protocols.append(
            {
                "key": k,
                "name": _short_name(k, r.display_name),
                "full": r.display_name,
                "color": PROTOCOL_COLORS.get(k, "#334155"),
                "total": round(r.total, 2),
                "coverage": round(r.coverage, 3),
                "insufficient": (r.coverage or 0) < 0.5,
                "known": r.known_items,
                "partial": r.coverage < 0.999,
                "dims": dims,
                "dims_na": [d.id for d in r.dimensions if d.score is None],
                "frames": r.frames_total,
                "conf": round(r.confidence, 2),
            }
        )

    by_proto = {k: {i.id: i for i in cmp.reports[k].all_items()} for k in order}

    groups = []
    all_items = []
    for dim_id, dim_name in DIMS:
        first = cmp.reports[order[0]]
        dim = next((d for d in first.dimensions if d.id == dim_id), None)
        if dim is None:  # pragma: no cover
            continue

        items = []
        for idx, it_def in enumerate(dim.items):
            rows = []
            for p in protocols:
                found = by_proto[p["key"]].get(it_def.id)
                if found is not None:
                    rows.append(_row(found, p))
            scores = [x["score"] for x in rows]
            # 全协议该项都不可评时跳过这一项，不参与最强/最弱维统计
            nums = [x for x in scores if x is not None]
            if not nums:
                continue
            top, low = max(nums), min(nums)
            delta = top - low
            leaders = [x for x in rows if x["score"] == top]
            card = {
                "id": it_def.id,
                "no": f"{dim_id}{idx + 1}",
                "name": it_def.name,
                "question": c.question_for(it_def.id, it_def.name),
                "rows": rows,
                "delta": delta,
                "tie": delta <= TIE_EPS,
                "leader_names": [x["name"] for x in leaders],
                "max": top,
                "min": low,
            }
            items.append(card)
            all_items.append({**card, "dim": dim_name})

        dim_scores = [{"key": p["key"], "name": p["name"], "color": p["color"],
                       "value": p["dims"].get(dim_id) or 0.0} for p in protocols]
        vals = [d["value"] for d in dim_scores]
        driver = max(items, key=lambda x: x["delta"]) if items else None
        groups.append(
            {
                "id": dim_id,
                "name": dim_name,
                "intro": c.DIM_INTRO.get(dim_id, ""),
                "weight": round(dim.weight, 3),
                "scores": dim_scores,
                "delta": round(max(vals) - min(vals), 1),
                "flat": max(vals) <= TIE_EPS,
                "driver": driver["question"] if driver and driver["delta"] > 0 else None,
                "items": items,
            }
        )

    return {
        "protocols": protocols,
        "groups": groups,
        "hero": _hero(protocols, groups, all_items),
        "findings": _findings(protocols, groups, all_items),
        "radar_notes": _dim_notes(groups),
    }


def _hero(protocols: list[dict], groups: list[dict], items: list[dict]) -> dict:
    winner = protocols[0]
    peers = [p for p in protocols[1:] if not p.get("insufficient")]
    weak = [p for p in protocols[1:] if p.get("insufficient")]
    gaps = [
        {"name": p["name"],
         "gap": round(winner["total"] - p["total"], 2)
         if (winner.get("total") is not None and p.get("total") is not None) else None}
        for p in peers
    ]

    ranked = sorted((g for g in groups if g["delta"] > TIE_EPS), key=lambda g: -g["delta"])
    flat = [g["name"] for g in groups if g["flat"]]

    if winner.get("insufficient"):
        sentence = (f"{winner['name']} 证据不足（仅 {winner['known']}/12 项可推断），"
                    "本次不给总分与排名——缺的是能力基线，不是协议本身的问题。")
    elif gaps:
        lead = "、".join(f"{g['name']} {g['gap']:.1f} 分" for g in gaps)
        sentence = f"{winner['name']} 总分最高（{winner['total']:.1f} 分），领先 {lead}。"
    else:
        sentence = f"{winner['name']} 总分 {winner['total']:.1f} 分。"

    if weak:
        names = "、".join(p["name"] for p in weak)
        sentence += f"另有 {len(weak)} 个协议（{names}）证据不足，仅给参考分、不参与排名。"

    if flat:
        num = f"{len(protocols)} 个协议" if len(protocols) > 1 else "该协议"
        sentence += f"但{'、'.join(flat)}维度上，{num}同为 0 分，这一维不构成区分度。"

    margin = ""
    if (len(protocols) >= 2
            and protocols[0].get("total") is not None
            and protocols[1].get("total") is not None):
        m = protocols[0]["total"] - protocols[1]["total"]
        if m < 3.0:
            margin = f"第一名与第二名只差 {m:.1f} 分，排名对权重敏感，不宜过度解读。"

    # 给每张卡配一句定位
    for p in protocols:
        dims = p["dims"]
        nonzero = {k: v for k, v in dims.items() if v > 0}
        best = max(nonzero, key=nonzero.get) if nonzero else None
        zero = [c.DIM_NOUN[k] for k, v in dims.items() if v <= TIE_EPS]
        if best:
            p["tagline"] = (
                f"{c.DIM_NOUN[best]}相对最好（{dims[best]:.1f}）"
                + (f"，{'、'.join(zero)}为 0" if zero else "")
            )
        else:
            p["tagline"] = "四维全部为 0"

    return {
        "winner": winner,
        "gaps": gaps,
        "sentence": sentence,
        "margin_note": margin,
        "split_dims": [{"name": g["name"], "delta": g["delta"]} for g in ranked],
        "flat_dims": flat,
    }


def _findings(protocols: list[dict], groups: list[dict], items: list[dict]) -> list[dict]:
    """三条关键发现，全部由数据生成，不含主观评价。"""
    out = []

    winner = protocols[0]
    if len(protocols) > 1:
        second = protocols[1]
        gap = winner["total"] - second["total"]
        out.append({
            "kind": "rank",
            "title": "排名",
            "text": f"{winner['name']} 以 {winner['total']:.1f} 分居首，比 {second['name']} 高 {gap:.1f} 分。",
        })
    else:  # pragma: no cover
        out.append({"kind": "rank", "title": "排名", "text": f"仅 {winner['name']} 参与。"})

    flat = [g for g in groups if g["flat"]]
    if flat:
        names = "、".join(g["name"] for g in flat)
        span = "这三个维度" if len(flat) >= 3 else (
            "这两个维度" if len(flat) == 2 else "这个维度"
        )
        out.append({
            "kind": "flat",
            "title": "共同缺口",
            "text": (
                f"{names}维度全部协议均为 0 分——{span}无法用于协议间选型，"
                "只能靠部署层的补偿措施。"
            ),
        })
    else:
        out.append({
            "kind": "flat",
            "title": "区分度",
            "text": "四个维度均有差异，评分对选型具有区分意义。",
        })

    if items:
        widest = max(items, key=lambda x: x["delta"])
        if widest["delta"] > 0:
            out.append({
                "kind": "gap",
                "title": "差距最大的一项",
                "text": (
                    f"「{widest['question']}」——{widest['leader_names'][0]} 得 {widest['max']} 分，"
                    f"最低 {widest['min']} 分，相差 {widest['delta']} 分。"
                ),
            })
        else:
            out.append({
                "kind": "gap",
                "title": "差距最大的一项",
                "text": "12 项指标中全部协议完全一致，无单项拉开差距。",
            })

    return out


def _dim_notes(groups: list[dict]) -> list[dict]:
    """维度解读：分值 + 是谁拉开的差距。"""
    out = []
    for g in groups:
        vals = " / ".join(
            f"{s['value']:.1f}" if s["value"] is not None else "不可评" for s in g["scores"]
        )
        if g["flat"]:
            note = "各协议同为 0 分，不构成区分度。"
        elif g["driver"]:
            note = f"极差 {g['delta']} 分，差距主要来自「{g['driver']}」。"
        else:  # pragma: no cover
            note = f"极差 {g['delta']} 分。"
        out.append(
            {
                "id": g["id"],
                "name": g["name"],
                "intro": g["intro"],
                "values": vals,
                "scores": g["scores"],
                "note": note,
                "flat": g["flat"],
            }
        )
    return out
