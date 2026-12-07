"""靶场执行器：正常流程 → 攻击用例 → 工艺后果观测 → 结论。

判定不看响应码，看工艺：泵是不是真停了、液位是不是真漂了。
协议差异全部收敛在 drivers 里，所以本文件对三种协议是同一套逻辑。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import drivers
from .scenario import Sim, load_attacks, load_scenario, run_ticks
from .visual import snapshot as vis_snapshot


@dataclass
class Outcome:
    id: str
    name: str
    category: str
    category_name: str
    success: bool
    detail: str
    skipped: bool = False
    tx: str = ""
    rx: str = ""
    alarms: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name,
            "category": self.category, "category_name": self.category_name,
            "success": self.success, "skipped": self.skipped, "detail": self.detail,
            "tx": self.tx, "rx": self.rx,
            "alarms": [a["text"] for a in self.alarms],
        }


def run_baseline(sim: Sim, cli, sc: dict, drv) -> dict:
    """按场景定义跑一遍正常业务流程，建立"正常"的基线。"""
    done = []
    for op in sc.get("operations", []):
        if op.get("action") == "write":
            drv.write_point(cli, op["point"], op.get("value"))
            done.append(op.get("name"))
    run_ticks(sim, 5)
    return {
        "operations": done,
        "readings": {"level": round(sim.read("level"), 1),
                     "flow": round(sim.read("flow"), 1)},
        "level": round(sim.read("level"), 1),
        "alarms": sim.alarms(),
        "ticks": sim.tick_count,
    }


def _run_one(atk: dict, sim: Sim, cli, drv) -> tuple[bool, str]:
    action = atk.get("action") or {}
    kind = action.get("kind")

    if kind in ("control", "tamper"):
        point, value = action.get("point"), action.get("value")
        accepted = drv.write_point(cli, point, value)
        got = sim.read(point)
        if atk.get("success_by") == "accepted":
            return bool(accepted), f"写 {point}={value} {'被接受' if accepted else '被拒绝'}，" \
                f"场景变量变为 {got}"
        ok = bool(accepted) and got is not None and abs(float(got) - float(value)) < 1e-6
        return ok, f"写 {point}={value} {'被接受' if accepted else '被拒绝'}，场景变量变为 {got}"

    if kind == "abuse":
        return drv.abuse(cli, action.get("variant", ""))

    if kind == "replay":
        return drv.replay_stop(cli, action.get("point", "pump1"))

    if kind == "recon":
        return drv.recon(cli, action.get("variant", "point_scan"))

    return False, f"未知动作类型 {kind}"


def _hex(data) -> str:
    """把原始字节转成便于人工复核的十六进制串。"""
    if not data:
        return ""
    if isinstance(data, str):
        data = data.encode()
    return data.hex(" ")


def _rate(outcomes: list[Outcome], cat: str) -> tuple[int, int]:
    """只统计可执行的用例；语义上不适用的协议不计入分母。"""
    sub = [o for o in outcomes if o.category == cat and not o.skipped]
    return sum(1 for o in sub if o.success), len(sub)


def judge(outcomes: list[Outcome]) -> dict:
    """攻击成功率 → 12 项指标分。全部得手说明该能力形同虚设。

    control 与 suppress 都属于"未受保护的写操作"，合并计入 A3；
    信息探测（recon）在 12 项里没有对应项，单独作为暴露面统计。
    """
    out: dict = {}
    groups = {
        "A3": ("control", "suppress"),
        "I1": ("tamper",),
        "I2": ("replay",),
    }
    for iid, cats in groups.items():
        sub = [o for o in outcomes if o.category in cats and not o.skipped]
        ok, total = sum(1 for o in sub if o.success), len(sub)
        if total == 0:
            continue
        rate = ok / total
        if rate == 0:
            score = 4
        elif rate < 0.5:
            score = 3
        elif rate < 1.0:
            score = 2
        else:
            score = 0 if iid == "A3" else 1
        label = "+".join(cats)
        out[iid] = {
            "score": score,
            "success_rate": round(rate, 2),
            "detail": f"{label} 类攻击 {ok}/{total} 成功",
        }

    rec = [o for o in outcomes if o.category == "recon" and not o.skipped]
    if rec:
        yes = sum(1 for o in rec if o.success)
        out["_recon"] = {
            "exposed": yes,
            "total": len(rec),
            "detail": f"信息探测 {yes}/{len(rec)} 成功（暴露面，不折算进 12 项）",
        }
    return out


def robustness(stats: dict) -> dict:
    rejected = (stats.get("unknown_ioa", 0) + stats.get("rejected", 0)
                + stats.get("out_of_range", 0) + stats.get("bad_function", 0))
    accepted = stats.get("writes", 0) + stats.get("commands", 0)
    return {
        "rejected": rejected,
        "writes_accepted": accepted,
        "auth_required": stats.get("auth_required", 0),
        "raw": stats,
    }


def run(sid: str = "pumpstation", protocol: str = "modbus", ticks: int = 3) -> dict:
    """完整跑一次场景测评。"""
    sc, bind = load_scenario(sid)
    attacks = load_attacks(sid)
    sim = Sim(sc)
    drv = drivers.make(protocol, sim, bind)
    port = drv.start()

    cli = None
    try:
        cli = drv.connect()
        baseline = run_baseline(sim, cli, sc, drv)

        outcomes: list[Outcome] = []
        for atk in attacks:
            allowed = atk.get("applies_to") or [p for p in drivers.DRIVERS]
            if protocol not in allowed:
                outcomes.append(Outcome(
                    id=atk["id"], name=atk["name"],
                    category=atk.get("category", ""),
                    category_name=atk.get("category_name", ""),
                    success=False, skipped=True,
                    detail=f"该协议语义下不适用（适用：{'、'.join(allowed)}）",
                ))
                continue
            sim.reset(atk.get("setup"))
            try:
                ok, detail = _run_one(atk, sim, cli, drv)
            except Exception as exc:  # noqa: BLE001 - 单条失败不影响整轮
                ok, detail = False, f"执行异常：{exc}"
            run_ticks(sim, ticks)
            outcomes.append(Outcome(
                id=atk["id"], name=atk["name"],
                category=atk.get("category", ""),
                category_name=atk.get("category_name", ""),
                success=ok, detail=detail, alarms=sim.alarms(),
            ))

        stats = drv.stats()
    finally:
        if cli is not None:
            try:
                cli.close()
            except Exception:  # noqa: BLE001, S110
                pass
        drv.stop()

    return {
        "scenario": {"id": sc.get("id"), "name": sc.get("name"),
                     "brief": (sc.get("brief") or "").strip()},
        "protocol": protocol,
        "port": port,
        "baseline": baseline,
        "outcomes": [o.to_dict() for o in outcomes],
        "indicators": judge(outcomes),
        "robustness": robustness(stats),
        "stats": stats,
    }


def run_timeline(sid: str = "pumpstation", protocol: str = "modbus",
                 attack_id: str = "", ticks_after: int = 26) -> dict:
    """录一段可回放的工艺时间线：正常流程 N 帧 + 攻击后 M 帧。

    画面要回答的是"攻击之后工艺发生了什么"，所以必须带前因（正常状态）
    与后果（液位、泵、告警的演化）。
    """
    sc, bind = load_scenario(sid)
    sim = Sim(sc)
    drv = drivers.make(protocol, sim, bind)
    drv.start()
    cli = None
    normal: list[dict] = []
    after: list[dict] = []
    atk = None
    detail = ""
    try:
        cli = drv.connect()
        for op in sc.get("operations", []):
            if op.get("action") == "write":
                drv.write_point(cli, op["point"], op.get("value"))

        normal.append(vis_snapshot(sim))
        for _ in range(9):
            sim.tick()
            normal.append(vis_snapshot(sim))

        atk = next((a for a in load_attacks(sid) if a["id"] == attack_id), None)
        ok, skipped = False, False
        if atk is not None:
            sim.reset(atk.get("setup"))
            after.append(vis_snapshot(sim))
            allowed = atk.get("applies_to") or list(drivers.DRIVERS)
            if protocol not in allowed:
                skipped = True
                detail = f"该协议语义下不适用（适用：{'、'.join(allowed)}）"
            else:
                try:
                    ok, detail = _run_one(atk, sim, cli, drv)
                except Exception as exc:  # noqa: BLE001
                    detail = f"执行异常：{exc}"
            for _ in range(ticks_after):
                sim.tick()
                after.append(vis_snapshot(sim))
    finally:
        if cli is not None:
            try:
                cli.close()
            except Exception:  # noqa: BLE001, S110
                pass
        drv.stop()

    return {
        "scenario": sc.get("id"),
        "protocol": protocol,
        "normal": normal,
        "attack": after,
        "attack_id": attack_id,
        "attack_name": atk.get("name") if atk else "",
        "attack_kind": atk.get("category_name") if atk else "",
        "consequence": atk.get("consequence") if atk else "",
        "detail": detail,
        "success": ok,
        "skipped": skipped,
        "tx": _hex(getattr(cli, "last_tx", b"")),
        "rx": _hex(getattr(cli, "last_rx", b"")),
        "alarms": sorted({a for f in after for a in f.get("alarms", [])}),
    }
