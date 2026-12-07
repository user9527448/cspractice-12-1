"""手写 SVG 图表。

不用 ECharts / Chart.js 的理由：现场断网时任何 CDN 都会白屏，
而这些图只需要几条线和一个多边形，服务端算好坐标直接输出最稳。
"""

from __future__ import annotations

import math

PROTOCOL_COLORS = {
    "iec104": "#2563eb",
    "s7comm": "#d97706",
    "modbus": "#64748b",
}

DIM_LABELS = {
    "A": "认证",
    "E": "加密",
    "I": "完整性",
    "L": "可审计",
}


def radar(series: list[dict], size: int = 420, max_value: float = 100.0) -> dict:
    """四维雷达图。

    series: [{"key": "iec104", "name": "IEC 104", "values": {"A":0,"E":0,"I":41.7,"L":50.0}}]
    """
    n = len(DIM_LABELS)
    cx = cy = size / 2.0
    radius = size / 2.0 - 58

    angles = [-math.pi / 2 + 2 * math.pi * i / n for i in range(n)]
    dims = list(DIM_LABELS)

    def point(angle: float, ratio: float) -> tuple[float, float]:
        rr = radius * ratio
        return cx + rr * math.cos(angle), cy + rr * math.sin(angle)

    # 网格环
    rings = []
    for level in (0.25, 0.5, 0.75, 1.0):
        pts = " ".join(
            f"{point(a, level)[0]:.1f},{point(a, level)[1]:.1f}" for a in angles
        )
        rings.append({
            "level": int(level * 100),
            "points": pts,
            "lx": round(cx + 4, 1),
            "ly": round(cy - radius * level, 1),
        })

    axes = []
    for i, a in enumerate(angles):
        x, y = point(a, 1.0)
        lx, ly = point(a, 1.0 + 0.20)
        axes.append(
            {
                "dim": dims[i],
                "label": DIM_LABELS[dims[i]],
                "x1": cx, "y1": cy, "x2": x, "y2": y,
                "lx": lx, "ly": ly,
            }
        )

    polys = []
    for s in series:
        vals = s.get("values") or {}
        pts = []
        for i, a in enumerate(angles):
            raw = vals.get(dims[i])
            # 缺能力基线的协议维度分是 None：按 0 画，让雷达图退化成原点，
            # 而不是让整页 500。页面上另有覆盖率提示说明哪些项不可评。
            ratio = max(0.0, min(1.0, float(raw if raw is not None else 0) / max_value))
            x, y = point(a, ratio)
            pts.append(f"{x:.1f},{y:.1f}")
        polys.append(
            {
                "key": s["key"],
                "name": s.get("name", s["key"]),
                "color": PROTOCOL_COLORS.get(s["key"], "#334155"),
                "points": " ".join(pts),
            }
        )

    return {
        "size": size,
        "cx": round(cx, 1),
        "cy": round(cy, 1),
        "radius": round(radius, 1),
        "rings": rings,
        "axes": axes,
        "polys": polys,
    }


def bars(dimensions: list[dict]) -> list[dict]:
    """维度分横向条形图的数据（宽度用百分数，交给 CSS）。"""
    out = []
    for dim in dimensions:
        rows = []
        for r in dim["protocols"]:
            rows.append(
                {
                    "key": r["key"],
                    "name": r["name"],
                    "value": r["value"],
                    "pct": round(max(0.0, min(100.0, r["value"] or 0.0)), 1),
                    "color": PROTOCOL_COLORS.get(r["key"], "#334155"),
                }
            )
        out.append({"id": dim["id"], "name": dim["name"], "weight": dim["weight"], "rows": rows})
    return out


def dim_bars(reports: list, weights: dict[str, float]) -> list[dict]:
    """从 ProtocolReport 列表直接构造维度对比数据。"""
    dims = []
    for dim_id, dim_name in DIM_LABELS.items():
        protocols = []
        for r in reports:
            d = next((x for x in r.dimensions if x.id == dim_id), None)
            # 缺能力基线时维度分是 None：图上按 0 画，但保留 None 供页面标注"不可评"
            val = d.score if d else None
            protocols.append(
                {
                    "key": r.key,
                    "name": r.display_name,
                    "value": round(val, 1) if isinstance(val, int | float) else None,
                }
            )
        dims.append(
            {
                "id": dim_id,
                "name": dim_name,
                "weight": round(weights.get(dim_id, 0.0), 3),
                "protocols": protocols,
                "delta": round(
                    max(p["value"] or 0.0 for p in protocols)
                    - min(p["value"] or 0.0 for p in protocols), 1
                ),
                "flat": max(p["value"] or 0.0 for p in protocols) < 0.05,
            }
        )
    return bars(dims)
