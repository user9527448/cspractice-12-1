"""靶场执行器：正常流程 → 攻击用例 → 工艺后果观测 → 结论。

判定不看响应码，看工艺：
  泵是不是真停了、液位是不是真漂了、告警是不是真响了。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .modbus_slave import ModbusClient, ModbusSlave
from .scenario import Sim, encode, load_attacks, load_scenario, point_map, run_ticks


@dataclass
class Outcome:
    id: str
    name: str
    category: str
    category_name: str
    success: bool
    detail: str
    alarms: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name,
            "category": self.category, "category_name": self.category_name,
            "success": self.success, "detail": self.detail,
            "alarms": [a["text"] for a in self.alarms],
        }


def _addr(bind: dict, point: str) -> tuple[str, int, dict]:
    spec = point_map(bind, "modbus").get(point) or {}
    return spec.get("area", "holding"), int(spec.get("addr", 0)), spec


def _write_point(cli: ModbusClient, bind: dict, point: str, value) -> bool:
    area, addr, spec = _addr(bind, point)
    if area in ("coil", "discrete"):
        return cli.write_coil(addr, bool(value))
    return cli.write_register(addr, encode(spec, value))


def _read_point(cli: ModbusClient, bind: dict, point: str):
    area, addr, spec = _addr(bind, point)
    if area in ("coil", "discrete"):
        return None
    raw = cli.read_holding(addr, 1)
    return raw[0] / float(spec.get("scale", 1) or 1) if raw else None


def run_baseline(sim: Sim, cli: ModbusClient, sc: dict, bind: dict) -> dict:
    """按场景定义跑一遍正常业务流程，建立基线。"""
    readings = {}
    for op in sc.get("operations", []):
        if op.get("action") == "read":
            for p in op.get("points", []):
                v = _read_point(cli, bind, p)
                if v is not None:
                    readings[p] = round(v, 1)
        elif op.get("action") == "write":
            _write_point(cli, bind, op["point"], op.get("value"))
    run_ticks(sim, 5)
    return {
        "operations": [o.get("name") for o in sc.get("operations", [])],
        "readings": readings,
        "level": round(sim.read("level"), 1),
        "alarms": sim.alarms(),
        "ticks": sim.tick_count,
    }


def _run_one(atk: dict, sim: Sim, cli: ModbusClient, bind: dict,
             replay_pdu: bytes | None) -> tuple[bool, str]:
    action = atk.get("action") or {}
    kind = action.get("kind")

    if kind in ("control", "tamper"):
        point, value = action.get("point"), action.get("value")
        ok = _write_point(cli, bind, point, value)
        want = float(value)
        got = sim.read(point)
        return bool(ok) and abs(float(got) - want) < 1e-6, \
            f"写 {point}={value} 被接受，场景变量变为 {got}"

    if kind == "abuse":
        variant = action.get("variant")
        if variant == "out_of_range":
            # 攻击成功 = 设备接受了越界写；被拒（异常码）说明有边界校验
            accepted = cli.write_register(60000, 1)
            return accepted, ("越界地址被接受，设备未校验地址范围" if accepted
                              else "越界地址被拒绝（返回异常码），边界校验有效")
        if variant == "bad_function":
            resp = cli.raw(bytes([0x2B, 0x0E, 0x01, 0x00]))
            handled = bool(resp) and (resp[0] & 0x80)
            return not handled, ("非法功能码返回异常码，健壮性正常" if handled
                                 else "非法功能码未被拒绝")
        return False, f"未实现的滥用变体 {variant}"

    if kind == "replay":
        if replay_pdu is None:
            return False, "没有可重放的基线控制报文"
        resp = cli.raw(replay_pdu[7:])  # 去掉 MBAP，只要 PDU
        point = action.get("point", "pump1")
        got = sim.read(point)
        return bool(resp) and float(got) == 0.0, \
            f"重放历史停机指令被接受，{point} 变为 {got}"

    return False, f"未知动作类型 {kind}"


def run(sid: str = "pumpstation", protocol: str = "modbus", ticks: int = 3) -> dict:
    """完整跑一次场景测评。"""
    sc, bind = load_scenario(sid)
    attacks = load_attacks(sid)
    sim = Sim(sc)
    slave = ModbusSlave(sim, bind)
    port = slave.start()

    try:
        cli = ModbusClient("127.0.0.1", port, unit=slave.unit)
        baseline = run_baseline(sim, cli, sc, bind)

        # 采一条合法的"停泵"指令，供重放用例使用
        _write_point(cli, bind, "pump1", 1)
        replay_pdu = None
        area, addr, _ = _addr(bind, "pump1")
        if area == "coil":
            import struct

            replay_pdu = struct.pack(">HHHB", 0x7FFF, 0, 6, slave.unit) + \
                bytes([0x05]) + struct.pack(">HH", addr, 0x0000)

        outcomes: list[Outcome] = []
        for atk in attacks:
            sim.reset(atk.get("setup"))
            try:
                ok, detail = _run_one(atk, sim, cli, bind, replay_pdu)
            except Exception as exc:  # noqa: BLE001 - 单条用例失败不影响整轮
                ok, detail = False, f"执行异常：{exc}"
            run_ticks(sim, ticks)
            outcomes.append(Outcome(
                id=atk["id"], name=atk["name"],
                category=atk.get("category", ""),
                category_name=atk.get("category_name", ""),
                success=ok, detail=detail, alarms=sim.alarms(),
            ))

        stats = dict(slave.stats)
        cli.close()
    finally:
        slave.stop()

    return {
        "scenario": {"id": sc.get("id"), "name": sc.get("name"), "brief": sc.get("brief", "").strip()},
        "protocol": protocol,
        "port": port,
        "baseline": baseline,
        "outcomes": [o.to_dict() for o in outcomes],
        "indicators": judge(outcomes),
        "robustness": robustness(stats),
        "stats": stats,
    }


def _rate(outcomes: list[Outcome], cat: str) -> tuple[int, int]:
    sub = [o for o in outcomes if o.category == cat]
    return sum(1 for o in sub if o.success), len(sub)


def judge(outcomes: list[Outcome]) -> dict:
    """把攻击成功率折算成 12 项里的对应指标分（0-4）。

    映射规则：全部成功 → 该能力形同虚设（0-1 分）；全部被拒 → 4 分。
    """
    out: dict = {}
    for cat, iid in (("control", "A3"), ("tamper", "I1"), ("replay", "I2")):
        ok, total = _rate(outcomes, cat)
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
        out[iid] = {
            "score": score,
            "success_rate": round(rate, 2),
            "detail": f"{cat} 类攻击 {ok}/{total} 成功",
        }
    return out


def robustness(stats: dict) -> dict:
    return {
        "bad_function_handled": stats.get("bad_function", 0) > 0,
        "out_of_range_handled": stats.get("out_of_range", 0) > 0,
        "exceptions": stats.get("exceptions", 0),
        "writes_accepted": stats.get("writes", 0),
        "auth_required": stats.get("auth_required", 0),
    }
