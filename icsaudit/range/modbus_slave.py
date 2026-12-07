"""最小 Modbus/TCP 从站 + 客户端工具。

从站把读写请求翻译成场景变量的读写——**不校验任何身份**，
这正是 Modbus 的真实安全状况：任何能连上 502 的主机都能改工艺参数。

保留符合规范的健壮性（非法功能码回异常 01、越界地址回异常 02），
因为真实设备大多如此；测评要能区分"没有认证"和"没有健壮性"这两件事。
"""

from __future__ import annotations

import socket
import struct
import threading

from .scenario import Sim, decode, encode, point_map

EXC_ILLEGAL_FUNCTION = 0x01
EXC_ILLEGAL_ADDRESS = 0x02


def mbap(tid: int, uid: int, pdu: bytes) -> bytes:
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, uid) + pdu


class ModbusSlave:
    """把场景变量暴露成 Modbus 寄存器/线圈。"""

    def __init__(self, sim: Sim, bindings: dict, host: str = "127.0.0.1", port: int = 0):
        self.sim = sim
        self.points = point_map(bindings, "modbus")
        self.unit = int((bindings.get("modbus") or {}).get("unit", 1))
        self.host = host
        self.port = port
        self.stats = {"requests": 0, "exceptions": 0, "writes": 0,
                      "out_of_range": 0, "bad_function": 0, "auth_required": 0}
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = False

        # 地址 → 点位名，便于 O(1) 查表
        self._by_addr: dict[tuple[str, int], tuple[str, dict]] = {}
        for name, spec in self.points.items():
            area = spec.get("area", "holding")
            self._by_addr[(area, int(spec["addr"]))] = (name, spec)

    # ------------------------------------------------------------------ 启停
    def start(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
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
                head = conn.recv(7)
                if len(head) < 7:
                    return
                tid, pid, length, uid = struct.unpack(">HHHB", head)
                body = b""
                need = max(0, length - 1)
                while len(body) < need:
                    chunk = conn.recv(need - len(body))
                    if not chunk:
                        return
                    body += chunk
                resp = self.frame(tid, uid, body)
                if resp:
                    conn.sendall(resp)
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:  # pragma: no cover
                pass

    # -------------------------------------------------------------- 协议处理
    def frame(self, tid: int, uid: int, pdu: bytes) -> bytes | None:
        if not pdu:
            return None
        self.stats["requests"] += 1
        fc = pdu[0]

        if fc in (0x01, 0x02):
            return self._read_bits(tid, uid, fc, pdu)
        if fc in (0x03, 0x04):
            return self._read_words(tid, uid, fc, pdu)
        if fc == 0x05:
            return self._write_coil(tid, uid, pdu)
        if fc == 0x06:
            return self._write_reg(tid, uid, pdu)
        if fc == 0x0F:
            return self._write_coils(tid, uid, pdu)
        if fc == 0x10:
            return self._write_regs(tid, uid, pdu)

        self.stats["bad_function"] += 1
        self.stats["exceptions"] += 1
        return mbap(tid, uid, bytes([fc | 0x80, EXC_ILLEGAL_FUNCTION]))

    def _exc(self, tid, uid, fc, code) -> bytes:
        self.stats["exceptions"] += 1
        return mbap(tid, uid, bytes([fc | 0x80, code]))

    def _read_bits(self, tid, uid, fc, pdu: bytes) -> bytes:
        addr, qty = struct.unpack(">HH", pdu[1:5])
        area = "coil" if fc == 0x01 else "discrete"
        bits = []
        for i in range(qty):
            name, spec = self._by_addr.get((area, addr + i), (None, None))
            bits.append(1 if (name and self.sim.read(name)) else 0)
        if not bits:
            return self._exc(tid, uid, fc, EXC_ILLEGAL_ADDRESS)
        payload = bytearray((len(bits) + 7) // 8)
        for i, b in enumerate(bits):
            if b:
                payload[i // 8] |= 1 << (i % 8)
        return mbap(tid, uid, bytes([fc, len(payload)]) + bytes(payload))

    def _read_words(self, tid, uid, fc, pdu: bytes) -> bytes:
        addr, qty = struct.unpack(">HH", pdu[1:5])
        words = []
        for i in range(qty):
            name, spec = self._by_addr.get(("holding" if fc == 0x03 else "input", addr + i), (None, None))
            words.append(encode(spec, self.sim.read(name)) if name else 0)
        body = b"".join(struct.pack(">H", w & 0xFFFF) for w in words)
        return mbap(tid, uid, bytes([fc, len(body)]) + body)

    def _write_coil(self, tid, uid, pdu: bytes) -> bytes:
        addr, value = struct.unpack(">HH", pdu[1:5])
        name, spec = self._by_addr.get(("coil", addr), (None, None))
        if name is None:
            self.stats["out_of_range"] += 1
            return self._exc(tid, uid, 0x05, EXC_ILLEGAL_ADDRESS)
        self.sim.write(name, 1 if value == 0xFF00 else 0)
        self.stats["writes"] += 1
        return mbap(tid, uid, pdu[:5])

    def _write_reg(self, tid, uid, pdu: bytes) -> bytes:
        addr, raw = struct.unpack(">HH", pdu[1:5])
        name, spec = self._by_addr.get(("holding", addr), (None, None))
        if name is None:
            self.stats["out_of_range"] += 1
            return self._exc(tid, uid, 0x06, EXC_ILLEGAL_ADDRESS)
        self.sim.write(name, decode(spec, raw))
        self.stats["writes"] += 1
        return mbap(tid, uid, pdu[:5])

    def _write_coils(self, tid, uid, pdu: bytes) -> bytes:
        addr, qty, nbytes = struct.unpack(">HHB", pdu[1:6])
        data = pdu[6 : 6 + nbytes]
        for i in range(qty):
            name, _ = self._by_addr.get(("coil", addr + i), (None, None))
            if name is None:
                self.stats["out_of_range"] += 1
                return self._exc(tid, uid, 0x0F, EXC_ILLEGAL_ADDRESS)
            bit = (data[i // 8] >> (i % 8)) & 1
            self.sim.write(name, bit)
        self.stats["writes"] += 1
        return mbap(tid, uid, pdu[:5])

    def _write_regs(self, tid, uid, pdu: bytes) -> bytes:
        addr, qty, nbytes = struct.unpack(">HHB", pdu[1:6])
        data = pdu[6 : 6 + nbytes]
        for i in range(qty):
            name, spec = self._by_addr.get(("holding", addr + i), (None, None))
            if name is None:
                self.stats["out_of_range"] += 1
                return self._exc(tid, uid, 0x10, EXC_ILLEGAL_ADDRESS)
            raw = struct.unpack(">H", data[i * 2 : i * 2 + 2])[0]
            self.sim.write(name, decode(spec, raw))
        self.stats["writes"] += 1
        return mbap(tid, uid, pdu[:5])


# ------------------------------------------------------------------ 客户端


class ModbusClient:
    def __init__(self, host: str, port: int, unit: int = 1, timeout: float = 1.5):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.unit = unit
        self.tid = 0
        # 最近一次收发的原始字节，供测评日志留证
        self.last_tx = b""
        self.last_rx = b""

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:  # pragma: no cover
            pass

    def _txn(self, pdu: bytes) -> bytes | None:
        self.tid = (self.tid + 1) & 0xFFFF
        frame = mbap(self.tid, self.unit, pdu)
        self.last_tx = frame
        self.sock.sendall(frame)
        head = self.sock.recv(7)
        if len(head) < 7:
            return None
        _tid, _pid, length, _uid = struct.unpack(">HHHB", head)
        body = b""
        while len(body) < length - 1:
            chunk = self.sock.recv(length - 1 - len(body))
            if not chunk:
                break
            body += chunk
        self.last_rx = head + body
        return body

    def read_holding(self, addr: int, qty: int = 1) -> list[int]:
        r = self._txn(bytes([0x03]) + struct.pack(">HH", addr, qty))
        if not r or r[0] & 0x80:
            return []
        return [struct.unpack(">H", r[2 + i * 2 : 4 + i * 2])[0] for i in range(qty)]

    def write_coil(self, addr: int, on: bool) -> bool:
        r = self._txn(bytes([0x05]) + struct.pack(">HH", addr, 0xFF00 if on else 0x0000))
        return bool(r) and not (r[0] & 0x80)

    def write_register(self, addr: int, value: int) -> bool:
        r = self._txn(bytes([0x06]) + struct.pack(">HH", addr, value & 0xFFFF))
        return bool(r) and not (r[0] & 0x80)

    def raw(self, pdu: bytes) -> bytes | None:
        return self._txn(pdu)
