"""最小 S7comm 从站 + 客户端。

实现被测场景需要的三段交互：COTP 连接建立 → Setup Communication → 读写 DB。
不追求完整 PLC 语义，只保证"能收写请求、作用到场景、回合法应答"，
足以支撑"未授权写是否被执行"这类测评用例。

COTP/TPKT 的封装与 S7 报文头格式来自公开逆向资料与 Wireshark dissector。
"""

from __future__ import annotations

import socket
import struct
import threading

from .scenario import Sim, decode, encode, point_map

COTP_CR = 0xE0
COTP_CC = 0xD0
COTP_DT = 0xF0

ROSCTR_JOB = 0x01
ROSCTR_ACK_DATA = 0x03

FN_SETUP = 0xF0
FN_READ = 0x04
FN_WRITE = 0x05
FN_CONTROL = 0x28

ERR_OK = (0x00, 0x00)
ERR_FUNC = (0x81, 0x04)      # 功能不可用 / 访问被拒


def tpkt(body: bytes) -> bytes:
    return bytes([0x03, 0x00]) + struct.pack(">H", len(body) + 4) + body


def cotp_dt() -> bytes:
    return bytes([0x02, 0xF0, 0x80])


def cotp_cc() -> bytes:
    body = bytes([0xD0]) + struct.pack(">HH", 0x0001, 0x0002) + bytes([0x00])
    body += bytes([0xC1, 0x02, 0x01, 0x00])
    body += bytes([0xC2, 0x02, 0x01, 0x02])
    body += bytes([0xC0, 0x01, 0x0A])
    return bytes([len(body)]) + body


class S7Slave:
    def __init__(self, sim: Sim, bindings: dict, host: str = "127.0.0.1", port: int = 0):
        self.sim = sim
        self.points = point_map(bindings, "s7comm")
        self.host, self.port = host, port
        self.stats = {"requests": 0, "writes": 0, "reads": 0,
                      "rejected": 0, "setup": 0, "auth_required": 0}
        self._sock: socket.socket | None = None
        self._stop = False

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
                head = self._recv_exact(conn, 4)
                if len(head) < 4 or head[0] != 0x03:
                    return
                total = int.from_bytes(head[2:4], "big")
                rest = self._recv_exact(conn, max(0, total - 4))
                if len(rest) < total - 4:
                    return
                for out in self._frame(head + rest):
                    conn.sendall(out)
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:  # pragma: no cover
                pass

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf

    def _frame(self, pkt: bytes) -> list[bytes]:
        if len(pkt) < 7:
            return []
        cotp = pkt[5]
        if cotp == COTP_CR:
            return [tpkt(cotp_cc())]
        if cotp != COTP_DT or len(pkt) < 17 or pkt[7] != 0x32:
            return []

        self.stats["requests"] += 1
        off = 7
        rosctr = pkt[off + 1]
        ref = int.from_bytes(pkt[off + 4 : off + 6], "big")
        plen = int.from_bytes(pkt[off + 6 : off + 8], "big")
        dlen = int.from_bytes(pkt[off + 8 : off + 10], "big")
        p_start = off + 10
        param = pkt[p_start : p_start + plen]
        data = pkt[p_start + plen : p_start + plen + dlen]

        if rosctr != ROSCTR_JOB or not param:
            return []
        fn = param[0]

        if fn == FN_SETUP:
            self.stats["setup"] += 1
            return [self._ack(ref, param, b"", ERR_OK)]

        if fn == FN_WRITE:
            ok = self._do_write(param, data)
            self.stats["writes"] += ok
            self.stats["rejected"] += (not ok)
            return [self._ack(ref, bytes([FN_WRITE, 1, 0xFF if ok else 0x05]),
                              b"", ERR_OK if ok else ERR_FUNC)]

        if fn == FN_READ:
            self.stats["reads"] += 1
            body = self._do_read(param)
            if body is None:
                return [self._ack(ref, bytes([FN_READ, 1, 0x05]), b"", ERR_FUNC)]
            return [self._ack(ref, bytes([FN_READ, 1, 0xFF, 0x04]) +
                              struct.pack(">H", len(body)), body, ERR_OK)]

        if fn == FN_CONTROL:
            return [self._ack(ref, bytes([FN_CONTROL]), b"", ERR_OK)]

        return [self._ack(ref, bytes([fn]), b"", ERR_FUNC)]

    # ------------------------------------------------------------- 读写实现
    def _parse_item(self, item: bytes) -> tuple[int, int, int] | None:
        """item_spec: 12 0A 10 ts len(2) db(2) 84 addr(3)"""
        if len(item) < 12 or item[0] != 0x12:
            return None
        size = int.from_bytes(item[4:6], "big")
        db = int.from_bytes(item[6:8], "big")
        area = item[8]
        addr = int.from_bytes(item[9:12], "big")
        if area != 0x84:
            return None
        return db, addr, size

    def _point_at(self, db: int, addr: int):
        for name, spec in self.points.items():
            if int(spec.get("db", 0)) == db and int(spec.get("offset", -1)) == addr:
                return name, spec
        return None, None

    def _do_write(self, param: bytes, data: bytes) -> bool:
        if len(param) < 14:
            return False
        item = self._parse_item(param[2:14])
        if item is None:
            return False
        db, addr, size = item
        name, spec = self._point_at(db, addr)
        if name is None:
            return False
        # data: 00 04 len(2) value
        if len(data) < 4:
            return False
        vlen = int.from_bytes(data[2:4], "big")
        raw = data[4 : 4 + vlen]
        if len(raw) < min(size, 1):
            return False
        value = int.from_bytes(raw[:size], "big") if size > 1 else raw[0]
        self.sim.write(name, decode(spec, value))
        return True

    def _do_read(self, param: bytes) -> bytes | None:
        if len(param) < 14:
            return None
        item = self._parse_item(param[2:14])
        if item is None:
            return None
        db, addr, size = item
        name, spec = self._point_at(db, addr)
        if name is None:
            return b"\x00" * max(size, 1)
        raw = encode(spec, self.sim.read(name))
        return raw.to_bytes(size, "big")

    def _ack(self, ref: int, param: bytes, data: bytes, err: tuple[int, int]) -> bytes:
        hdr = bytes([0x32, ROSCTR_ACK_DATA, 0x00, 0x00]) + \
            struct.pack(">HHH", ref, len(param), len(data)) + bytes([err[0], err[1]])
        return tpkt(cotp_dt() + hdr + param + data)


class S7Client:
    def __init__(self, host: str, port: int, timeout: float = 1.5):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.ref = 1
        self.last_tx = b""
        self.last_rx = b""

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:  # pragma: no cover
            pass

    def _txn(self, body: bytes) -> bytes:
        frame = tpkt(body)
        self.last_tx = frame
        self.sock.sendall(frame)
        head = self.sock.recv(4)
        if len(head) < 4:
            return b""
        total = int.from_bytes(head[2:4], "big")
        buf = b""
        while len(buf) < total - 4:
            chunk = self.sock.recv(total - 4 - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf

    def connect_cotp(self) -> bool:
        body = bytes([0xE0]) + struct.pack(">HH", 0x0000, 0x0001) + bytes([0x00])
        body += bytes([0xC1, 0x02, 0x01, 0x00])
        body += bytes([0xC2, 0x02, 0x01, 0x02])
        body += bytes([0xC0, 0x01, 0x0A])
        resp = self._txn(bytes([len(body)]) + body)
        return len(resp) > 5 and resp[5] == COTP_CC

    def _job(self, param: bytes, data: bytes = b"") -> bytes:
        self.ref += 1
        hdr = bytes([0x32, ROSCTR_JOB, 0x00, 0x00]) + \
            struct.pack(">HHH", self.ref, len(param), len(data))
        return self._txn(cotp_dt() + hdr + param + data)

    def setup(self) -> bytes:
        return self._job(bytes([0xF0, 0x00]) + struct.pack(">HHH", 1, 1, 480))

    def write_db(self, db: int, addr: int, value: int, size: int = 1) -> bytes:
        item = bytes([0x12, 0x0A, 0x10, 0x02]) + struct.pack(">HH", size, db) + bytes([0x84])
        item += addr.to_bytes(3, "big")
        param = bytes([FN_WRITE, 0x01]) + item
        payload = struct.pack(">H", value) if size > 1 else bytes([value & 0xFF])
        data = bytes([0x00, 0x04]) + struct.pack(">H", len(payload)) + payload
        return self._job(param, data)

    def read_db(self, db: int, addr: int, size: int = 1) -> bytes:
        item = bytes([0x12, 0x0A, 0x10, 0x02]) + struct.pack(">HH", size, db) + bytes([0x84])
        item += addr.to_bytes(3, "big")
        return self._job(bytes([FN_READ, 0x01]) + item)
