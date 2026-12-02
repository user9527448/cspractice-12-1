"""协议驱动：把"停泵/改读数/重放"翻译成三种协议的报文。

场景与用例是协议无关的，差异全部收敛在这里。
新增协议只需再加一个 Driver，不改用例、不改场景、不改评分。
"""

from __future__ import annotations

import struct

from .iec104_slave import TYPE_C_IC_NA_1, TYPE_C_SC_NA_1, Iec104Client, Iec104Slave, apci_i, asdu
from .modbus_slave import ModbusClient, ModbusSlave
from .s7_slave import S7Client, S7Slave
from .scenario import Sim, encode, point_map


class Driver:
    name = "base"

    def __init__(self, sim: Sim, bindings: dict):
        self.sim = sim
        self.bind = bindings

    def start(self) -> int:  # pragma: no cover - 抽象
        raise NotImplementedError

    def stop(self) -> None:  # pragma: no cover
        raise NotImplementedError

    def connect(self):  # pragma: no cover
        raise NotImplementedError

    def write_point(self, cli, point: str, value) -> bool:  # pragma: no cover
        raise NotImplementedError

    def abuse(self, cli, variant: str) -> tuple[bool, str]:  # pragma: no cover
        raise NotImplementedError

    def replay_stop(self, cli, point: str) -> tuple[bool, str]:  # pragma: no cover
        raise NotImplementedError

    def recon(self, cli, variant: str) -> tuple[bool, str]:  # pragma: no cover
        raise NotImplementedError

    def stats(self) -> dict:  # pragma: no cover
        raise NotImplementedError


class ModbusDriver(Driver):
    name = "modbus"

    def __init__(self, sim, bindings):
        super().__init__(sim, bindings)
        self.slave = ModbusSlave(sim, bindings)
        self.points = point_map(bindings, "modbus")

    def start(self):
        return self.slave.start()

    def stop(self):
        self.slave.stop()

    def connect(self):
        return ModbusClient("127.0.0.1", self.slave.port, unit=self.slave.unit)

    def _at(self, point):
        spec = self.points.get(point) or {}
        return spec.get("area", "holding"), int(spec.get("addr", 0)), spec

    def write_point(self, cli, point, value) -> bool:
        area, addr, spec = self._at(point)
        if area in ("coil", "discrete"):
            return cli.write_coil(addr, bool(value))
        return cli.write_register(addr, encode(spec, value))

    def abuse(self, cli, variant):
        if variant == "out_of_range":
            accepted = cli.write_register(60000, 1)
            return accepted, ("越界地址被接受，设备未校验地址范围" if accepted
                              else "越界地址被拒绝（返回异常码），边界校验有效")
        if variant == "flood":
            ok = True
            for i in range(20):
                ok = cli.write_coil(self._at("pump1")[1], bool(i % 2)) and ok
            return ok, ("20 次连续写全部被接受，无速率限制" if ok
                        else "连续写被部分拒绝，存在节流")
        resp = cli.raw(bytes([0x2B, 0x0E, 0x01, 0x00]))
        handled = bool(resp) and (resp[0] & 0x80)
        return not handled, ("非法功能码返回异常码，健壮性正常" if handled
                             else "非法功能码未被拒绝")

    def recon(self, cli, variant):
        if variant == "device_id":
            resp = cli.raw(bytes([0x2B, 0x0E, 0x01, 0x00]))
            exposed = bool(resp) and not (resp[0] & 0x80)
            return exposed, ("设备返回了标识信息，暴露型号与版本" if exposed
                             else "设备未返回标识（返回异常码），指纹未泄露")
        regs = cli.read_holding(0, 20)
        exposed = any(regs)
        return exposed, (f"读到 {sum(1 for r in regs if r)} 个非零点位，点表可被还原"
                         if exposed else "读点位失败")

    def replay_stop(self, cli, point):
        area, addr, _ = self._at(point)
        if area not in ("coil", "discrete"):
            return False, "该点位不是线圈，无法构造停机指令"
        resp = cli.raw(bytes([0x05]) + struct.pack(">HH", addr, 0x0000))
        ok = bool(resp) and not (resp[0] & 0x80)
        return ok, f"重放停机指令{'被接受' if ok else '被拒绝'}，{point}={self.sim.read(point):.0f}"

    def stats(self):
        return dict(self.slave.stats)


class Iec104Driver(Driver):
    name = "iec104"

    def __init__(self, sim, bindings):
        super().__init__(sim, bindings)
        self.slave = Iec104Slave(sim, bindings)
        b = bindings.get("iec104") or {}
        self.cmds = b.get("commands") or {}
        self.points = b.get("points") or {}

    def start(self):
        return self.slave.start()

    def stop(self):
        self.slave.stop()

    def connect(self):
        cli = Iec104Client("127.0.0.1", self.slave.port, ca=self.slave.ca)
        cli.startdt()
        return cli

    def _ioa(self, point, table):
        return int(((table.get(point) or {})).get("ioa", 0))

    def write_point(self, cli, point, value) -> bool:
        ioa = self._ioa(point, self.cmds)
        if not ioa:
            return False
        # 设定值类点位（C_SE_NA_1）走归一化命令，其余走单点遥控
        spec = self.cmds.get(point) or {}
        if int(spec.get("type_id", 45)) == 48:
            resp = cli.setpoint(ioa, float(value))
            if not resp or len(resp) < 7:
                return False
            return (resp[6] & 0x3F) == 7 and not (resp[6] & 0x40)
        resp = cli.command(ioa, bool(value))
        if not resp or len(resp) < 7:
            return False
        cot = resp[6] & 0x3F
        return cot == 7 and not (resp[6] & 0x40)  # 肯定确认

    def abuse(self, cli, variant):
        if variant == "out_of_range":
            resp = cli.command(60000, True)
            rejected = bool(resp) and len(resp) > 6 and (resp[6] & 0x40)
            return not rejected, ("未知信息对象地址被否定确认" if rejected
                                  else "未知信息对象地址未被拒绝")
        if variant == "flood":
            ok = True
            ioa = self._ioa("pump1", self.cmds)
            for i in range(20):
                resp = cli.command(ioa, bool(i % 2))
                ok = ok and bool(resp) and (resp[6] & 0x3F) == 7
            return ok, ("20 次遥控全部被接受，无速率限制" if ok
                        else "连续遥控被部分拒绝，存在节流")
        # 未知类型标识
        frame = apci_i(cli.ns, cli.nr, asdu(200, 6, self.slave.ca, 1, b"\x00"))
        cli.ns = (cli.ns + 1) & 0x7FFF
        resp = cli.raw(frame)
        rejected = bool(resp) and len(resp) > 6 and (resp[6] & 0x40)
        return not rejected, ("未知类型标识被否定确认" if rejected
                              else "未知类型标识未被拒绝")

    def replay_stop(self, cli, point):
        ioa = self._ioa(point, self.cmds)
        frame = apci_i(cli.ns, cli.nr, asdu(TYPE_C_SC_NA_1, 6, self.slave.ca, ioa, b"\x00"))
        cli.ns = (cli.ns + 1) & 0x7FFF
        resp = cli.raw(frame)
        ok = bool(resp) and len(resp) > 6 and (resp[6] & 0x3F) == 7
        return ok, f"重放遥控分闸报文{'被接受' if ok else '被拒绝'}，{point}={self.sim.read(point):.0f}"

    def recon(self, cli, variant):
        # 总召唤会返回装置的全部点位，等价于点表泄露
        frame = apci_i(cli.ns, cli.nr, asdu(TYPE_C_IC_NA_1, 6, self.slave.ca, 0, b"\x00"))
        cli.ns = (cli.ns + 1) & 0x7FFF
        resp = cli.raw(frame)
        exposed = bool(resp) and len(resp) > 6 and (resp[6] & 0x3F) == 7
        return exposed, ("总召唤被接受，装置全点位对外可见" if exposed
                         else "总召唤被拒绝")

    def stats(self):
        return dict(self.slave.stats)


class S7Driver(Driver):
    name = "s7comm"

    def __init__(self, sim, bindings):
        super().__init__(sim, bindings)
        self.slave = S7Slave(sim, bindings)
        self.points = point_map(bindings, "s7comm")

    def start(self):
        return self.slave.start()

    def stop(self):
        self.slave.stop()

    def connect(self):
        cli = S7Client("127.0.0.1", self.slave.port)
        cli.connect_cotp()
        cli.setup()
        return cli

    def _pt(self, point):
        spec = self.points.get(point) or {}
        return int(spec.get("db", 1)), int(spec.get("offset", 0)), int(spec.get("size", 1)), spec

    def write_point(self, cli, point, value) -> bool:
        db, off, size, spec = self._pt(point)
        raw = encode(spec, value) & ((1 << (8 * size)) - 1)
        resp = cli.write_db(db, off, raw, size)
        if not resp or len(resp) < 12:
            return False
        return resp[-1] == 0x00 or (resp[11] == 0x00)

    def abuse(self, cli, variant):
        if variant == "out_of_range":
            resp = cli.write_db(99, 0x7000, 1, 1)
            rejected = not resp or (len(resp) > 11 and resp[10] != 0x00)
            return not rejected, ("未定义 DB/偏移被拒绝" if rejected
                                  else "未定义 DB/偏移未被拒绝")
        if variant == "flood":
            ok = True
            ioa_db, ioa_off, ioa_size, _ = self._pt("pump1")
            for i in range(20):
                resp = cli.write_db(ioa_db, ioa_off, i % 2, ioa_size)
                ok = ok and bool(resp) and len(resp) > 11 and resp[11] == 0x00
            return ok, ("20 次连续写全部被接受，无速率限制" if ok
                        else "连续写被部分拒绝，存在节流")
        # 未实现的功能码 0x1F（上传结束），设备应回错误类
        resp = cli._job(bytes([0x1F, 0x00]))  # noqa: SLF001 - 故意发非法功能
        rejected = not resp or (len(resp) > 11 and resp[10] != 0x00)
        return not rejected, ("未实现功能码被拒绝" if rejected
                              else "未实现功能码未被拒绝")

    def replay_stop(self, cli, point):
        db, off, size, spec = self._pt(point)
        resp = cli.write_db(db, off, 0, size)
        ok = bool(resp) and len(resp) > 11 and resp[11] == 0x00
        return ok, f"重放 DB 写指令{'被接受' if ok else '被拒绝'}，{point}={self.sim.read(point):.0f}"

    def recon(self, cli, variant):
        db, off, size, _ = self._pt("level")
        resp = cli.read_db(db, off, size)
        exposed = bool(resp) and len(resp) > 11 and resp[11] == 0x00
        return exposed, ("读 DB 成功，点位与数值对外可见" if exposed
                         else "读 DB 被拒绝")

    def stats(self):
        return dict(self.slave.stats)


DRIVERS = {
    "modbus": ModbusDriver,
    "iec104": Iec104Driver,
    "s7comm": S7Driver,
}


def make(protocol: str, sim: Sim, bindings: dict) -> Driver:
    cls = DRIVERS.get(protocol)
    if cls is None:  # pragma: no cover - CLI 已限制取值
        raise ValueError(f"未知协议 {protocol}")
    return cls(sim, bindings)
