"""逐项横向对比：把"三个协议各一张表"改造成"一屏矩阵 + 可展开依据"。

设计目标（对应使用者的两种读法）：
  一目了然：只看色阶与极差列，就能判断哪一项拉开的差距最大；
  可细究  ：展开任一项，三协议的依据并排对照，能读到"为什么 A 比 B 高"。

关键取舍：不生成机械的"对比结论"文案。
分数差是客观的，但"为什么差"必须由各自的判定依据说话——
所以展开面板把三份依据并排放在一起，让读者横向读完自己得出归因，
避免用模板话术替代论证。
"""

from __future__ import annotations

from .. import config
from .charts import PROTOCOL_COLORS

DIMS = [("A", "认证"), ("E", "加密"), ("I", "完整性"), ("L", "可审计")]

# 分差小于此值时按"并列"处理，避免 0.01 的抖动被讲成"领先"
TIE_EPS = 0.05


def _short_name(key: str, fallback: str) -> str:
    """矩阵里用短名（S7comm / Modbus / IEC 104），否则结论句会被全称撑爆。"""
    try:
        return config.spec_kb()["protocols"][key].get("short") or fallback
    except (KeyError, TypeError):  # pragma: no cover - 配置缺失时退回全称
        return fallback


def _score_class(score: int) -> str:
    return f"s{max(0, min(4, int(score)))}"


def _next_anchor(anchor: dict, score: int) -> dict | None:
    """找出比当前分高的最近一档锚点，告诉读者"还差什么"。"""
    levels = []
    for k in (anchor or {}):
        try:
            levels.append(int(k))
        except (TypeError, ValueError):
            continue
    higher = sorted(x for x in levels if x > score)
    if not higher:
        return None
    lv = higher[0]
    return {"level": lv, "text": (anchor or {}).get(str(lv), "")}


def _cell(item, key: str, name: str, color: str) -> dict:
    return {
        "key": key,
        "name": name,
        "color": color,
        "score": item.score,
        "cls": _score_class(item.score),
        "spec": item.spec_score,
        "observed": item.observed_score,
        "basis": item.basis,
        "basis_label": "实测" if item.basis == "sample" else "规范",
        "conf": round(item.confidence, 2),
        "low_conf": item.confidence < 0.4,
        "evidence": item.evidence,
        "rationale": item.rationale,
        "anchor": item.anchor,
        "next": _next_anchor(item.anchor, item.score),
    }


def build(cmp) -> dict:
    """构造四层视图数据。"""
    order = [k for k, _ in cmp.ranking]
    protocols = [
        {
            "key": k,
            "name": _short_name(k, cmp.reports[k].display_name),
            "full": cmp.reports[k].display_name,
            "color": PROTOCOL_COLORS.get(k, "#334155"),
            "total": round(cmp.reports[k].total, 2),
        }
        for k in order
    ]

    # 预取每协议的项，避免循环里反复扫
    by_proto = {k: {i.id: i for i in cmp.reports[k].all_items()} for k in order}

    groups = []
    for dim_id, dim_name in DIMS:
        dim_reports = {k: cmp.reports[k] for k in order}
        dim = next(
            (d for d in dim_reports[order[0]].dimensions if d.id == dim_id), None
        )
        item_defs = dim.items if dim else []

        items = []
        for it in item_defs:
            cells = []
            for p in protocols:
                found = by_proto[p["key"]].get(it.id)
                if found is None:  # pragma: no cover - 数据完整时应恒存在
                    continue
                cells.append(_cell(found, p["key"], p["name"], p["color"]))

            scores = [c["score"] for c in cells]
            top, low = max(scores), min(scores)
            delta = top - low
            leaders = [c for c in cells if c["score"] == top]
            items.append(
                {
                    "id": it.id,
                    "name": it.name,
                    "cells": cells,
                    "delta": delta,
                    "max": top,
                    "min": low,
                    "tie": delta <= TIE_EPS,
                    "leader_names": [c["name"] for c in leaders],
                    "position": _position(len(leaders), len(cells)),
                }
            )

        dim_scores = [
            {
                "key": p["key"],
                "name": p["name"],
                "color": p["color"],
                "value": round(next(d.score for d in dim_reports[p["key"]].dimensions if d.id == dim_id), 1),
            }
            for p in protocols
        ]
        vals = [d["value"] for d in dim_scores]
        groups.append(
            {
                "id": dim_id,
                "name": dim_name,
                "weight": round(dim.weight, 3) if dim else 0.0,
                "scores": dim_scores,
                "delta": round(max(vals) - min(vals), 1),
                "all_zero": max(vals) <= TIE_EPS,
                "items": items,
            }
        )

    return {
        "protocols": protocols,
        "groups": groups,
        "headline": _headline(cmp, protocols, groups),
    }


def _position(n_leaders: int, n_total: int) -> str:
    if n_leaders >= n_total:
        return "并列"
    if n_leaders >= 2:
        return "并列领先"
    return "单列"


def _headline(cmp, protocols: list[dict], groups: list[dict]) -> dict:
    """一屏结论：谁第一、领先多少、差距集中在哪、哪里没有区分度。"""
    winner = protocols[0]
    gaps = [
        {"name": p["name"], "gap": round(winner["total"] - p["total"], 2)}
        for p in protocols[1:]
    ]

    # 按维度极差排序，只保留真正拉开差距的
    ranked = sorted(
        (g for g in groups if g["delta"] > TIE_EPS), key=lambda g: -g["delta"]
    )
    split_dims = [{"name": g["name"], "delta": g["delta"]} for g in ranked]
    flat_dims = [g["name"] for g in groups if g["all_zero"]]

    # 真实样本下若 104 与 S7 差距很小，要主动点出来，避免过度解读
    margin_note = ""
    if len(protocols) >= 2:
        m = protocols[0]["total"] - protocols[1]["total"]
        if m < 3.0:
            margin_note = f"第一名与第二名的差距仅 {m:.2f} 分，排名对权重敏感，不宜过度解读。"

    parts = [f"{winner['name']} 以 {winner['total']:.2f} 分居首"]
    if gaps:
        parts.append("领先 " + "、".join(f"{g['name']} {g['gap']:.2f} 分" for g in gaps))
    sentence = "，".join(parts) + "。"

    if split_dims:
        sentence += "差距集中在 " + "、".join(
            f"{d['name']}（{d['delta']} 分）" for d in split_dims
        ) + "。"
    if flat_dims:
        sentence += "而 " + "、".join(flat_dims) + " 三协议同为 0 分，不构成区分度。"

    return {
        "winner": winner,
        "gaps": gaps,
        "sentence": sentence,
        "split_dims": split_dims,
        "flat_dims": flat_dims,
        "margin_note": margin_note,
        "robust": cmp.robustness,
    }
