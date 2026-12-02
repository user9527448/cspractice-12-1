"""通用探针引擎测试。

靶场不按协议写适配，所以这里验证的是"机制"：
  - 原样重放被接受 → 判无重放防护
  - 原样接受、变异被拒 → 判有完整性校验
  - 连接失败 → 不崩，给出可读错误

被测目标用本地起的最小 TCP 服务，不依赖任何工业协议。
"""

from __future__ import annotations

import socket
import threading
from pathlib import Path

import pytest

from icsaudit.core import adapters, probe, session
from icsaudit.core.model import Frame

REAL = Path(__file__).resolve().parent.parent / "samples" / "real"


class _Server:
    """最小的 TCP 服务：读到数据就回一个字节，或在首包后主动断开。"""

    def __init__(self, mode: str = "echo"):
        self.mode = mode
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self._t = threading.Thread(target=self._serve, daemon=True)
        self._t.start()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    if self.mode == "echo":
                        conn.sendall(b"\x00")
                    elif self.mode == "close":
                        break
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def _frames(n: int = 6) -> list[Frame]:
    return [
        Frame(no=i, ts=float(i), src="10.0.0.1", dst="10.0.0.2",
              sport=40000, dport=502,
              payload=bytes([0x00, i, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0, 0, 0, 10]))
        for i in range(1, n + 1)
    ]


def test_client_pdus_extracts_only_client_direction():
    pdus = probe.client_pdus(_frames(4))
    assert len(pdus) == 4
    assert all(p[0] == 0x00 for p in pdus)


def test_mutate_changes_middle_byte():
    src = bytes(range(16))
    out = probe._mutate(src)  # noqa: SLF001 - 变换函数本身就是要测的对象
    assert len(out) == len(src)
    assert out != src
    assert out[0] == src[0]  # 首字节不动，避免只测到分帧健壮性


def test_truncate_shortens():
    src = bytes(range(16))
    out = probe._truncate(src)  # noqa: SLF001
    assert 0 < len(out) < len(src)


def test_replay_accepted_means_no_anti_replay():
    srv = _Server("echo")
    try:
        res = probe.run(_frames(6), probe.Target("127.0.0.1", srv.port, timeout=0.5))
    finally:
        srv.close()
    assert res["probes"]["replay"].verdict == "accepted"
    assert res["active_scores"]["I2"] == 1
    assert "重放" in res["evidence"]["I2"][0]


def test_replay_rejected_means_protection():
    srv = _Server("close")
    try:
        res = probe.run(_frames(6), probe.Target("127.0.0.1", srv.port, timeout=0.5))
    finally:
        srv.close()
    assert res["probes"]["replay"].verdict == "rejected"
    assert res["active_scores"]["I2"] == 3


def test_connect_failure_is_reported_not_raised():
    # 关闭的端口：连接会被拒绝，必须给出可读错误而不是抛异常
    res = probe.run(_frames(2), probe.Target("127.0.0.1", 1, timeout=0.3))
    err = res["probes"]["replay"].error or res.get("error")
    assert err, "连接失败必须给出可读错误"


def test_empty_sample_is_handled():
    res = probe.run([], probe.Target("127.0.0.1", 1, timeout=0.2))
    assert res.get("error")


@pytest.mark.skipif(not (REAL / "modbus_real.pcap").exists(), reason="样本缺失")
def test_probe_against_real_capture():
    frames = session.reassemble(adapters.load_frames(REAL / "modbus_real.pcap"))
    pdus = probe.client_pdus(frames)
    assert len(pdus) > 10
    srv = _Server("echo")
    try:
        res = probe.run(frames, probe.Target("127.0.0.1", srv.port, timeout=0.5, max_pdus=10))
    finally:
        srv.close()
    assert res["pdus"] == len(pdus)
    assert res["probes"]["replay"].sent > 0
