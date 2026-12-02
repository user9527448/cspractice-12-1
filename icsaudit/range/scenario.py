"""场景层：工业过程的物理仿真与点表绑定。

场景与协议完全解耦：这里只描述"液位怎么涨、泵怎么排、什么情况算告警"，
以及"这些变量在每种协议里对应哪个地址"。协议服务端只做一件事：
把读写请求翻译成场景变量的读写。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .. import config

SCENARIO_DIR = config.DATA_DIR / "scenarios"
ATTACK_DIR = config.DATA_DIR / "attacks"


def _load_yaml(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def load_scenario(sid: str) -> tuple[dict, dict]:
    """返回（场景定义, 点表绑定）。"""
    sc = _load_yaml(SCENARIO_DIR / f"{sid}.yaml")
    bind = _load_yaml(SCENARIO_DIR / f"{sid}.bindings.yaml")
    return sc, bind.get("bindings", {})


def load_attacks(sid: str) -> list[dict]:
    path = ATTACK_DIR / f"{sid}.yaml"
    if not path.exists():
        return []
    data = _load_yaml(path)
    cats = data.get("categories", {})
    out = []
    for a in data.get("attacks", []):
        a["category_name"] = cats.get(a.get("category", ""), a.get("category", ""))
        out.append(a)
    return out


def _compare(value, op: str, target) -> bool:
    try:
        if op == ">":
            return value > target
        if op == "<":
            return value < target
        if op == ">=":
            return value >= target
        if op == "<=":
            return value <= target
        if op == "==":
            return value == target
        if op == "!=":
            return value != target
    except TypeError:  # pragma: no cover - 类型不匹配时视为不成立
        return False
    return False


@dataclass
class Sim:
    """工业过程仿真器。协议层通过 read/write 操作它。"""

    spec: dict
    values: dict = field(default_factory=dict)
    tick_count: int = 0
    alarms_fired: list = field(default_factory=list)
    initial: dict = field(default_factory=dict)

    def __post_init__(self):
        for v in self.spec.get("vars", []):
            self.values[v["id"]] = float(v["init"])
        self.initial = dict(self.values)

    # ------------------------------------------------------------------ 状态
    def reset(self, overrides: dict | None = None) -> None:
        self.values = dict(self.initial)
        if overrides:
            self.values.update({k: float(v) for k, v in overrides.items()})
        self.tick_count = 0
        self.alarms_fired = []

    def read(self, name: str):
        return self.values.get(name)

    def write(self, name: str, value) -> bool:
        """写入工艺变量。返回是否被接受（协议层不校验，所以恒为 True）。"""
        if name not in self.values:
            return False
        self.values[name] = float(value)
        return True

    # ---------------------------------------------------------------- 物理演化
    def tick(self) -> None:
        sim = self.spec.get("simulation", {})
        tank = sim.get("tank")
        if not tank:
            return

        inflow = 0.0
        src = sim.get("inflow_source")
        if not src or self.values.get(src):
            inflow = float(sim.get("inflow", 0.0))

        pumps = sim.get("pumps", [])
        running = [p for p in pumps if self.values.get(p, 0)]
        outflow = len(running) * float(sim.get("outflow_per_pump", 0.0))

        lo, hi = (sim.get("limits", {}).get(tank) or [0, 100])
        self.values[tank] = max(lo, min(hi, self.values[tank] + inflow - outflow))
        self.values["flow"] = len(running) * float(sim.get("flow_per_pump", 0.0))
        self.tick_count += 1

    def alarms(self) -> list[dict]:
        # 报警门控：alarm_enable=0 时整体不上报（对应"报警抑制"攻击）
        gate = self.spec.get("alarm_gate")
        if gate and not self.values.get(gate, 1):
            return []

        fired = []
        for a in self.spec.get("alarms", []):
            var, op, val = a.get("var"), a.get("op", "=="), a.get("value")
            cur = self.values.get(var)
            if cur is None or not _compare(cur, op, val):
                continue
            req = a.get("require")
            if req and not _compare(self.values.get(req["var"]), req.get("op", "=="), req.get("value")):
                continue
            fired.append({"id": a.get("id"), "text": a.get("text")})
        return fired

    def snapshot(self) -> dict:
        return dict(self.values)


def run_ticks(sim: Sim, n: int = 1) -> None:
    for _ in range(n):
        sim.tick()


# --------------------------------------------------------------------- 点表


def point_map(bindings: dict, protocol: str) -> dict:
    return ((bindings.get(protocol) or {}).get("points")) or {}


def encode(spec: dict, value) -> int:
    """工程值 → 寄存器原始值。"""
    scale = float(spec.get("scale", 1) or 1)
    return int(round(float(value) * scale))


def decode(spec: dict, raw: int):
    scale = float(spec.get("scale", 1) or 1)
    return raw / scale
