"""工艺组态画面：把场景状态画成 SCADA 风格的 SVG，并支持时间线回放。

为什么要这个：
  报表里"得手/被拒"是抽象结论，看不出工艺到底发生了什么。
  组态画面把"泵停了、液位往上顶、告警灯亮"画出来，
  攻击的后果才变得直观——这也是工业现场 HMI 本来的样子。

实现要点：
  服务端只画一帧（静态 SVG，零 JS 依赖），
  时间线以 JSON 内嵌，前端用几行原生 JS 改属性做回放。
  断网环境照样能跑。
"""

from __future__ import annotations

from .scenario import Sim

# 画布与主要区域
W, H = 760, 380
TANK = {"x": 250, "y": 90, "w": 200, "h": 210}


def _water_y(level: float) -> float:
    level = max(0.0, min(100.0, float(level)))
    return TANK["y"] + TANK["h"] * (1 - level / 100.0)


def snapshot(sim: Sim, alarm_ids: list[str] | None = None) -> dict:
    """取一帧工艺状态。"""
    return {
        "level": round(float(sim.read("level") or 0), 1),
        "flow": round(float(sim.read("flow") or 0), 1),
        "pump1": int(sim.read("pump1") or 0),
        "pump2": int(sim.read("pump2") or 0),
        "valve_in": int(sim.read("valve_in") or 0),
        "alarms": [a["id"] for a in (sim.alarms() if alarm_ids is None else [])],
    }


def process_svg(state: dict) -> str:
    """画一帧组态图。元素带 id，供前端回放时改属性。"""
    level = state["level"]
    y = _water_y(level)
    wh = TANK["y"] + TANK["h"] - y
    p1, p2 = state["pump1"], state["pump2"]
    valve = state["valve_in"]
    alarm = bool(state.get("alarms"))

    tank = TANK
    # 泵的状态色
    c1 = "#059669" if p1 else "#94a3b8"
    c2 = "#059669" if p2 else "#94a3b8"
    # 阀门状态色
    vc = "#059669" if valve else "#dc2626"
    vtxt = "开" if valve else "关"
    # 水位颜色：越高越危险
    wc = "#dc2626" if level > 90 else ("#f59e0b" if level > 75 else ("#38bdf8" if level > 20 else "#f97316"))

    return f"""<svg viewBox="0 0 {W} {H}" width="100%" xmlns="http://www.w3.org/2000/svg" font-family="system-ui,-apple-system,Segoe UI,sans-serif">
  <defs>
    <linearGradient id="waterg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="{wc}" stop-opacity=".75"/>
      <stop offset="100%" stop-color="{wc}" stop-opacity=".95"/>
    </linearGradient>
    <marker id="arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
      <path d="M0,0 L6,3 L0,6 Z" fill="#94a3b8"/>
    </marker>
  </defs>

  <rect x="0" y="0" width="{W}" height="{H}" fill="#f8fafc" rx="10"/>
  <text x="24" y="34" font-size="13" font-weight="700" fill="#0f172a">污水处理提升泵站 · 工艺组态</text>

  <!-- 告警灯 -->
  <circle id="alarm-lamp" cx="{W - 46}" cy="28" r="9"
          fill="{'#ef4444' if alarm else '#e2e8f0'}" opacity="{'1' if alarm else '.7'}"/>
  <text id="alarm-text" x="{W - 62}" y="33" font-size="11" text-anchor="end"
        fill="{'#b91c1c' if alarm else '#94a3b8'}" font-weight="{'700' if alarm else '400'}">
    {'告警' if alarm else '正常'}
  </text>

  <!-- 进水管 + 阀门 -->
  <path d="M60 130 H200" stroke="#94a3b8" stroke-width="10" fill="none" stroke-linecap="round"/>
  <path d="M120 130 l14 -14 l14 14" stroke="{vc}" stroke-width="4" fill="none"/>
  <rect id="valve-box" x="112" y="146" width="46" height="22" rx="5" fill="{vc}" opacity=".14"/>
  <text id="valve-text" x="135" y="161" font-size="11" text-anchor="middle" fill="{vc}" font-weight="700">{vtxt}</text>
  <text x="60" y="112" font-size="11" fill="#64748b">进水阀 V1</text>

  <!-- 集水井 -->
  <rect x="{tank['x']}" y="{tank['y']}" width="{tank['w']}" height="{tank['h']}"
        fill="#eef2f7" stroke="#cbd5e1" stroke-width="2" rx="6"/>
  <rect id="water" x="{tank['x'] + 2}" y="{y:.1f}" width="{tank['w'] - 4}"
        height="{max(0, wh):.1f}" fill="url(#waterg)" rx="4"/>
  <rect x="{tank['x']}" y="{tank['y']}" width="{tank['w']}" height="{tank['h']}"
        fill="none" stroke="#94a3b8" stroke-width="2" rx="6"/>

  <!-- 液位刻度 -->
  <line x1="{tank['x'] - 10}" y1="{tank['y'] + tank['h'] * 0.1}" x2="{tank['x']}" y2="{tank['y'] + tank['h'] * 0.1}" stroke="#ef4444" stroke-width="2" stroke-dasharray="4 3"/>
  <text x="{tank['x'] - 14}" y="{tank['y'] + tank['h'] * 0.1 + 4}" font-size="10" text-anchor="end" fill="#ef4444">90</text>
  <line x1="{tank['x'] - 10}" y1="{tank['y'] + tank['h'] * 0.9}" x2="{tank['x']}" y2="{tank['y'] + tank['h'] * 0.9}" stroke="#f97316" stroke-width="2" stroke-dasharray="4 3"/>
  <text x="{tank['x'] - 14}" y="{tank['y'] + tank['h'] * 0.9 + 4}" font-size="10" text-anchor="end" fill="#f97316">10</text>

  <text x="{tank['x'] + tank['w'] / 2}" y="{tank['y'] - 12}" font-size="12" text-anchor="middle" fill="#475569">集水井</text>
  <text id="level-text" x="{tank['x'] + tank['w'] / 2}" y="{tank['y'] + tank['h'] / 2 + 6}"
        font-size="26" font-weight="700" text-anchor="middle" fill="#0f172a">{level:.1f}%</text>

  <!-- 两台泵 -->
  <g id="pump1-g">
    <rect x="255" y="308" width="60" height="46" rx="8" fill="{c1}" opacity=".16"/>
    <circle id="pump1" cx="285" cy="331" r="15" fill="{c1}"/>
    <text x="285" y="336" font-size="11" text-anchor="middle" fill="#fff" font-weight="700">P1</text>
    <text id="pump1-label" x="285" y="370" font-size="10" text-anchor="middle" fill="#64748b">{'运行' if p1 else '停止'}</text>
  </g>
  <g id="pump2-g">
    <rect x="385" y="308" width="60" height="46" rx="8" fill="{c2}" opacity=".16"/>
    <circle id="pump2" cx="415" cy="331" r="15" fill="{c2}"/>
    <text x="415" y="336" font-size="11" text-anchor="middle" fill="#fff" font-weight="700">P2</text>
    <text id="pump2-label" x="415" y="370" font-size="10" text-anchor="middle" fill="#64748b">{'运行' if p2 else '停止'}</text>
  </g>

  <!-- 出水管 + 流量 -->
  <path d="M{TANK['x'] + TANK['w']} 331 H660" stroke="#94a3b8" stroke-width="10" fill="none" stroke-linecap="round" marker-end="url(#arrow)"/>
  <text x="600" y="312" font-size="11" fill="#64748b">出水</text>
  <text id="flow-text" x="600" y="356" font-size="16" font-weight="700" fill="#0f172a">{state['flow']:.1f}</text>
  <text x="636" y="356" font-size="10" fill="#64748b">m³/h</text>
</svg>"""


def state_json(state: dict) -> dict:
    """给前端回放用的精简结构。"""
    return {
        "level": round(state["level"], 1),
        "flow": round(state["flow"], 1),
        "pump1": state["pump1"],
        "pump2": state["pump2"],
        "valve": state["valve_in"],
        "alarm": bool(state.get("alarms")),
    }
