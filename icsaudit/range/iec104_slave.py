"""最小 IEC 60870-5-104 从站 + 客户端。

从站把遥控（C_SC_NA_1）直接作用到场景变量——104 没有应用层认证，
任何能连上 2404 的主机都能下发分合闸，这是它的真实安全状况。

同时保留协议规范要求的健壮性：未知信息对象地址返回否定确认（COT=47），
以便测评能区分"没有认证"与"没有边界检查"。
"""

from __future__ import annotations

import socket
import struct
import threading

from .scenario import Sim

U_STARTDT_ACT = 0x07
U_STARTDT_CON = 0x0B
U_STOPDT_ACT = 0x13
U_TESTFR_ACT = 0x43

COT_ACT = 6
COT_ACT_CON = 7
COT_UNKNOWN_IOA = 47

TYPE_C_SC_NA_1 = 45
TYPE_M_SP_NA_1 = 1
TYPE_M_ME_NC_1 = 13
TYPE_C_IC_NA_1 = 100
TYPE_C_SE_NA_1 = 48


def apci_u(c0: int) -> bytes:
    return bytes([0x68, 0x04, c0, 0x00, 0x00, 0x00])


def apci_s(nr: int) -> bytes:
    return bytes([0x68, 0x04, 0x01, 0x00]) + struct.pack("<H", (nr << 1) & 0xFFFF)


def apci_i(ns: int, nr: int, asdu: bytes) -> bytes:
    ctrl = struct.pack("<HH", (ns << 1) & 0xFFFF, (nr << 1) & 0xFFFF)
    return bytes([0x68, len(ctrl) + len(asdu)]) + ctrl + asdu


def asdu(type_id: int, cot: int, ca: int, ioa: int, payload: bytes = b"") -> bytes:
    return bytes([type_id, 0x01, cot, 0x00]) + struct.pack(">H", ca) + \
        ioa.to_bytes(3, "big") + payload


class Iec104Slave:
    def __init__(self, sim: Sim, bindings: dict, host: str = "127.0.0.1", port: int = 0):
        self.sim = sim
        b = bindings.get("iec104") or {}
        self.ca = int(b.get("common_address", 1))
        self.points = b.get("points") or {}
        self.commands = b.get("commands") or {}
        self._by_ioa_cmd = {int(v["ioa"]): (k, v) for k, v in self.commands.items()}
        self._by_ioa_pt = {int(v["ioa"]): (k, v) for k, v in self.points.items()}
        self.host, self.port = host, port
        self.stats = {"requests": 0, "commands": 0, "unknown_ioa": 0,
                      "startdt": 0, "auth_required": 0}
        self._sock: socket.socket | None = None
        self._stop = False
        self._ns = 0

    def start(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()
        return self.port

    def stop(self) -> None:
        self._stop = True
        try:
            if self._sock:
                self._sock.close()
        except OSError:  # pragma: no cover
            pass

    def _serve(self) -> None:
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(5.0)
        try:
            while not self._stop:
                head = conn.recv(2)
                if len(head) < 2 or head[0] != 0x68:
                    return
                rest = b""
                need = head[1]
                while len(rest) < need:
                    chunk = conn.recv(need - len(rest))
                    if not chunk:
                        return
                    rest += chunk
                for out in self._apdu(rest):
                    conn.sendall(out)
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:  # pragma: no cover
                pass

    def _apdu(self, rest: bytes) -> list[bytes]:
        if len(rest) < 4:
            return []
        c0 = rest[0]
        if c0 & 0x03 == 0x03:  # U 格式
            self.stats["startdt"] += c0 == U_STARTDT_ACT
            if c0 == U_STARTDT_ACT:
                return [apci_u(U_STARTDT_CON)]
            return []
        if c0 == 0x01:  # S 格式，仅确认
            return []
        if c0 & 0x01:
            return []

        # I 格式
        self.stats["requests"] += 1
        asdu_bytes = rest[4:]
        if len(asdu_bytes) < 6:
            return []
        type_id = asdu_bytes[0]
        # COT 仅用于回显确认，无需单独取值
        ca = int.from_bytes(asdu_bytes[4:6], "big")
        ioa = int.from_bytes(asdu_bytes[6:9], "big") if len(asdu_bytes) >= 9 else 0
        body = asdu_bytes[9:]

        if type_id == TYPE_C_IC_NA_1:  # 总召唤
            return [self._idata(ca, cot=COT_ACT_CON, tid=TYPE_C_IC_NA_1, ioa=0,
                                payload=b"\x00")]

        if type_id == TYPE_C_SE_NA_1:
            self.stats["commands"] += 1
            hit = self._by_ioa_cmd.get(ioa)
            if hit is None:
                self.stats["unknown_ioa"] += 1
                return [self._idata(ca, cot=COT_UNKNOWN_IOA | 0x40, tid=type_id, ioa=ioa,
                                    payload=body[:3] or b"\x00\x00\x00")]
            name, _spec = hit
            # NVA 为归一化值（-1..1 对应 -32768..32767），按百分数还原
            if len(body) >= 2:
                nva = int.from_bytes(body[:2], "big", signed=True)
                self.sim.write(name, round(nva / 32767 * 100, 2))
            return [self._idata(ca, cot=COT_ACT_CON, tid=type_id, ioa=ioa,
                                payload=body[:3] or b"\x00\x00\x00")]

        if type_id == TYPE_C_SC_NA_1:
            self.stats["commands"] += 1
            hit = self._by_ioa_cmd.get(ioa)
            if hit is None:
                self.stats["unknown_ioa"] += 1
                return [self._idata(ca, cot=COT_UNKNOWN_IOA | 0x40, tid=type_id, ioa=ioa,
                                    payload=body[:1] or b"\x00")]
            name, _spec = hit
            on = bool(body and (body[0] & 0x01))
            self.sim.write(name, 1 if on else 0)
            return [self._idata(ca, cot=COT_ACT_CON, tid=type_id, ioa=ioa,
                                payload=bytes([body[0] if body else 0]))]

        return [self._idata(ca, cot=COT_UNKNOWN_IOA | 0x40, tid=type_id, ioa=ioa,
                            payload=b"")]

    def _idata(self, ca: int, cot: int, tid: int, ioa: int, payload: bytes) -> bytes:
        frame = apci_i(self._ns, self._ns, asdu(tid, cot, ca, ioa, payload))
        self._ns = (self._ns + 1) & 0x7FFF
        return frame


class Iec104Client:
    def __init__(self, host: str, port: int, ca: int = 1, timeout: float = 1.5):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.ca = ca
        self.ns = 0
        self.nr = 0
        self.last_tx = b""
        self.last_rx = b""

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:  # pragma: no cover
            pass

    def _recv_apdu(self) -> bytes:
        head = self.sock.recv(2)
        if len(head) < 2:
            return b""
        body = b""
        while len(body) < head[1]:
            chunk = self.sock.recv(head[1] - len(body))
            if not chunk:
                break
            body += chunk
        self.last_rx = head + body
        return body

    def startdt(self) -> bool:
        self.sock.sendall(apci_u(U_STARTDT_ACT))
        try:
            ack = self._recv_apdu()
        except OSError:
            return False
        return bool(ack) and ack[0] == U_STARTDT_CON

    def setpoint(self, ioa: int, value: float) -> bytes:
        """下发设定值命令 C_SE_NA_1（NVA 归一化）。"""
        nva = int(round(float(value) / 100 * 32767))
        nva = max(-32768, min(32767, nva))
        frame = apci_i(self.ns, self.nr, asdu(TYPE_C_SE_NA_1, COT_ACT, self.ca, ioa,
                                              nva.to_bytes(2, "big", signed=True) + b"\x00"))
        self.ns = (self.ns + 1) & 0x7FFF
        self.sock.sendall(frame)
        try:
            return self._recv_apdu()
        except OSError:
            return b""

    def command(self, ioa: int, on: bool, type_id: int = TYPE_C_SC_NA_1) -> bytes:
        frame = apci_i(self.ns, self.nr, asdu(type_id, COT_ACT, self.ca, ioa,
                                              bytes([0x01 if on else 0x00])))
        self.ns = (self.ns + 1) & 0x7FFF
        self.sock.sendall(frame)
        try:
            return self._recv_apdu()
        except OSError:
            return b""

    def raw(self, apdu: bytes) -> bytes:
        self.last_tx = apdu
        self.sock.sendall(apdu)
        try:
            return self._recv_apdu()
        except OSError:
            return b""

    def command_ioa(self, point: str, bindings: dict) -> int:
        spec = ((bindings.get("iec104") or {}).get("commands") or {}).get(point) or {}
        return int(spec.get("ioa", 0))
