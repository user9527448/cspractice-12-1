"""生成三协议样本集（正常 + 异常 + 混合）。

样本是**结构忠实**的合成流量：MBAP/TPKT+COTP+S7/APCI+ASDU 的字段布局、
长度字段、序号语义都按规范构造，但不是真实设备抓包。

局限（必须写进报告第 9 章）：
  - 合成样本只能验证"解析与判定逻辑自洽"，不能替代真实抓包对协议实现的覆盖；
  - 后续应补入 Wireshark SampleCaptures 等公开真实 pcap 做交叉验证。

用法：
    python scripts/make_samples.py [--out samples]
"""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw, wrpcap

CLIENT = "192.168.10.10"
SERVER = "192.168.10.20"
SPORT = 40000


# --------------------------------------------------------------------- 链路封装


def _pkt(src: str, dst: str, sport: int, dport: int, payload: bytes, seq: int, ack: int) -> object:
    # 显式给 MAC，避免 scapy 去查 ARP（无 winpcap 时会刷一堆告警）
    pkt = (
        Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, flags="PA", seq=seq, ack=ack, window=8192)
        / Raw(load=payload)
    )
    return pkt


def build_pcap(pairs: list[tuple[str, bytes]], dport: int, out: Path, t0: float = 1_700_000_000.0):
    """pairs: [('c'|'s', payload), ...]，自动维护双向 seq/ack。"""
    cseq, sseq = 1000, 5000
    pkts = []
    for i, (direction, payload) in enumerate(pairs):
        ts = t0 + i * 0.02
        if direction == "c":
            pkt = _pkt(CLIENT, SERVER, SPORT, dport, payload, cseq, sseq)
            cseq += len(payload)
        else:
            pkt = _pkt(SERVER, CLIENT, dport, SPORT, payload, sseq, cseq)
            sseq += len(payload)
        pkt.time = ts
        pkts.append(pkt)
    out.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(out), pkts)
    return out, len(pkts)


# ------------------------------------------------------------------- Modbus/TCP


def mbap(tid: int, uid: int, pdu: bytes) -> bytes:
    return struct.pack(">HHHB", tid, 0, 1 + len(pdu), uid) + pdu


def mb_read_req(tid: int, addr: int, qty: int, fc: int = 3) -> bytes:
    return mbap(tid, 1, bytes([fc]) + struct.pack(">HH", addr, qty))


def mb_read_resp(tid: int, qty: int, fc: int = 3) -> bytes:
    data = bytes([0x01] * (qty * 2 if fc in (3, 4) else max(1, qty // 8)))
    return mbap(tid, 1, bytes([fc, len(data)]) + data)


def mb_write_coil(tid: int, addr: int, on: bool = True) -> bytes:
    return mbap(tid, 1, bytes([0x05]) + struct.pack(">HH", addr, 0xFF00 if on else 0x0000))


def mb_write_reg(tid: int, addr: int, val: int) -> bytes:
    return mbap(tid, 1, bytes([0x06]) + struct.pack(">HH", addr, val))


def mb_write_multi(tid: int, addr: int, values: list[int]) -> bytes:
    body = b"".join(struct.pack(">H", v) for v in values)
    return mbap(tid, 1, bytes([0x10]) + struct.pack(">HHB", addr, len(values), len(body)) + body)


def mb_exception(tid: int, fc: int, code: int) -> bytes:
    return mbap(tid, 1, bytes([fc | 0x80, code]))


def make_modbus_normal(out: Path):
    pairs = []
    tid = 1
    for _ in range(6):
        for addr in (0, 10, 20):
            pairs.append(("c", mb_read_req(tid, addr, 10)))
            pairs.append(("s", mb_read_resp(tid, 10)))
            tid += 1
    return build_pcap(pairs, 502, out)


def make_modbus_anomaly(out: Path):
    pairs = []
    tid = 1
    for addr in (0, 10):
        pairs.append(("c", mb_read_req(tid, addr, 10)))
        pairs.append(("s", mb_read_resp(tid, 10)))
        tid += 1
    # 未授权写线圈：把线圈 0..7 全部置 1
    for off in range(4):
        pairs.append(("c", mb_write_coil(tid, off, True)))
        pairs.append(("s", mbap(tid, 1, bytes([0x05]) + struct.pack(">HH", off, 0xFF00))))
        tid += 1
    # 批量写保持寄存器：篡改设定值
    pairs.append(("c", mb_write_multi(tid, 100, [1234, 5678, 9012])))
    pairs.append(("s", mbap(tid, 1, bytes([0x10]) + struct.pack(">HH", 100, 3))))
    tid += 1
    pairs.append(("c", mb_write_reg(tid, 200, 0)))
    pairs.append(("s", mbap(tid, 1, bytes([0x06]) + struct.pack(">HH", 200, 0))))
    tid += 1
    # 非法功能码探测
    pairs.append(("c", mbap(tid, 1, bytes([0x2B, 0x0E, 0x01, 0x00]))))
    pairs.append(("s", mb_exception(tid, 0x2B, 0x01)))
    tid += 1
    pairs.append(("c", mb_read_req(tid, 60000, 200)))  # 越界地址
    pairs.append(("s", mb_exception(tid, 0x03, 0x02)))
    return build_pcap(pairs, 502, out)


# ---------------------------------------------------------------------- S7comm


def tpkt(cotp_and_s7: bytes) -> bytes:
    return bytes([0x03, 0x00]) + struct.pack(">H", len(cotp_and_s7) + 4) + cotp_and_s7


def cotp_cr() -> bytes:
    # LI=17, CR, dst-ref, src-ref, class, 三个参数（src-tsap/dst-tsap/tpdu-size）
    body = bytes([0xE0]) + struct.pack(">HH", 0x0000, 0x0001) + bytes([0x00])
    body += bytes([0xC1, 0x02, 0x01, 0x00])  # src TSAP
    body += bytes([0xC2, 0x02, 0x01, 0x02])  # dst TSAP
    body += bytes([0xC0, 0x01, 0x0A])        # TPDU size 1024
    return bytes([len(body)]) + body


def cotp_cc() -> bytes:
    body = bytes([0xD0]) + struct.pack(">HH", 0x0001, 0x0002) + bytes([0x00])
    body += bytes([0xC1, 0x02, 0x01, 0x00])
    body += bytes([0xC2, 0x02, 0x01, 0x02])
    body += bytes([0xC0, 0x01, 0x0A])
    return bytes([len(body)]) + body


def cotp_dt() -> bytes:
    return bytes([0x02, 0xF0, 0x80])


def s7_job(ref: int, param: bytes, data: bytes = b"") -> bytes:
    hdr = bytes([0x32, 0x01, 0x00, 0x00]) + struct.pack(">HHH", ref, len(param), len(data))
    return tpkt(cotp_dt() + hdr + param + data)


def s7_ack_data(ref: int, param: bytes, data: bytes = b"", err: tuple[int, int] = (0, 0)) -> bytes:
    hdr = bytes([0x32, 0x03, 0x00, 0x00]) + struct.pack(">HHH", ref, len(param), len(data))
    hdr += bytes([err[0], err[1]])
    return tpkt(cotp_dt() + hdr + param + data)


def s7_setup() -> bytes:
    # 建立通信：F0 00 maxAmqCaller maxAmqCallee pduLength
    return bytes([0xF0, 0x00]) + struct.pack(">HHH", 1, 1, 480)


def s7_read_db(ref: int, db: int = 1, start: int = 0, size: int = 4) -> bytes:
    item = bytes([0x12, 0x0A, 0x10, 0x02]) + struct.pack(">HH", size, db) + bytes([0x84])
    item += start.to_bytes(3, "big")
    return s7_job(ref, bytes([0x04, 0x01]) + item)


def s7_write_db(ref: int, value: int, db: int = 1, start: int = 0) -> bytes:
    item = bytes([0x12, 0x0A, 0x10, 0x02]) + struct.pack(">HH", 2, db) + bytes([0x84])
    item += start.to_bytes(3, "big")
    data = bytes([0x00, 0x04]) + struct.pack(">H", 2) + struct.pack(">H", value)
    return s7_job(ref, bytes([0x05, 0x01]) + item, data)


def s7_plc_control_stop(ref: int) -> bytes:
    # PLC 控制 0x28，子功能 0x03（STOP 类）
    param = bytes([0x28]) + bytes([0x00, 0x00, 0x00, 0x00, 0xFD, 0x00, 0x00, 0x09])
    return s7_job(ref, param)


def make_s7_normal(out: Path):
    pairs = []
    pairs.append(("c", tpkt(cotp_cr())))
    pairs.append(("s", tpkt(cotp_cc())))
    pairs.append(("c", s7_job(1, s7_setup())))
    pairs.append(("s", s7_ack_data(1, s7_setup())))
    ref = 2
    for db, start in ((1, 0), (1, 4), (2, 0), (3, 0)):
        pairs.append(("c", s7_read_db(ref, db, start)))
        pairs.append(("s", s7_ack_data(ref, bytes([0x04, 0x01, 0xFF, 0x04]) + struct.pack(">H", 4),
                                       struct.pack(">HH", 0, 0) + b"\x00\x00")))
        ref += 1
    return build_pcap(pairs, 102, out)


def make_s7_anomaly(out: Path):
    pairs = []
    pairs.append(("c", tpkt(cotp_cr())))
    pairs.append(("s", tpkt(cotp_cc())))
    pairs.append(("c", s7_job(1, s7_setup())))
    pairs.append(("s", s7_ack_data(1, s7_setup())))
    # 未授权写 DB
    pairs.append(("c", s7_write_db(2, 0xDEAD, db=1, start=0)))
    pairs.append(("s", s7_ack_data(2, bytes([0x05, 0x01, 0xFF]))))
    pairs.append(("c", s7_write_db(3, 0x0000, db=1, start=4)))
    pairs.append(("s", s7_ack_data(3, bytes([0x05, 0x01, 0xFF]))))
    # 停机指令
    pairs.append(("c", s7_plc_control_stop(4)))
    pairs.append(("s", s7_ack_data(4, bytes([0x28]), err=(0x00, 0x00))))
    return build_pcap(pairs, 102, out)


# --------------------------------------------------------------- IEC 60870-5-104


def apci_i(ns: int, nr: int, asdu: bytes) -> bytes:
    ctrl = struct.pack("<HH", (ns << 1) & 0xFFFF, (nr << 1) & 0xFFFF)
    return bytes([0x68, len(ctrl) + len(asdu)]) + ctrl + asdu


def apci_s(nr: int) -> bytes:
    return bytes([0x68, 0x04, 0x01, 0x00]) + struct.pack("<H", (nr << 1) & 0xFFFF)


def apci_u(c0: int) -> bytes:
    return bytes([0x68, 0x04, c0, 0x00, 0x00, 0x00])


def asdu_simple(type_id: int, cot: int, ioa: int, ca: int = 1, payload: bytes = b"\x00" * 5,
                timetag: bool = False) -> bytes:
    head = bytes([type_id, 0x01, cot, 0x00]) + struct.pack(">H", ca) + ioa.to_bytes(3, "big")
    body = head + payload
    if timetag:
        # CP56Time2a：毫秒(2) 分 时 日 月 年
        body += struct.pack("<H", 1234) + bytes([10, 12, 1, 12, 25])
    return body


def make_iec104_normal(out: Path):
    pairs = [("c", apci_u(0x07)), ("s", apci_u(0x0B))]  # STARTDT act/con
    pairs.append(("c", apci_i(0, 0, asdu_simple(100, 6, 0))))   # 总召唤
    pairs.append(("s", apci_i(0, 1, asdu_simple(100, 7, 0))))   # 总召唤确认
    ns_s = 1
    for i in range(24):
        type_id = (1, 9, 13, 30)[i % 4]
        cot = 3 if i % 4 != 3 else 2
        pairs.append(("c", apci_i(i + 1, ns_s, asdu_simple(type_id, cot, 100 + i, timetag=(type_id == 30)))))
        ns_s += 1
        if i % 8 == 7:
            pairs.append(("s", apci_s(ns_s)))
    pairs.append(("c", apci_u(0x13)))
    return build_pcap(pairs, 2404, out)


def make_iec104_anomaly(out: Path):
    pairs = [("c", apci_u(0x07)), ("s", apci_u(0x0B))]
    ns_c, ns_s = 0, 0
    pairs.append(("c", apci_i(ns_c, ns_s, asdu_simple(100, 6, 0))))
    ns_c += 1
    pairs.append(("s", apci_i(ns_s, ns_c, asdu_simple(100, 7, 0))))
    ns_s += 1
    # 未授权遥控：分/合闸，多条不同 IOA，快速连发
    for ioa in (5001, 5002, 5003, 5004):
        pairs.append(("c", apci_i(ns_c, ns_s, asdu_simple(45, 6, ioa, payload=bytes([0x01])))))
        ns_c += 1
        pairs.append(("s", apci_i(ns_s, ns_c, asdu_simple(45, 7, ioa, payload=bytes([0x01])))))
        ns_s += 1
    # 设定值下发
    pairs.append(("c", apci_i(ns_c, ns_s, asdu_simple(48, 6, 6001, payload=b"\x00\x00\x7a\x44"))))
    return build_pcap(pairs, 2404, out)


# ------------------------------------------------------------------------- 主流程


def make_modbus_tls(out: Path):
    """Modbus Security（802/TLS）形态：端口 502 上直接跑 TLS 记录。

    用途：验证 E2（实际加密会话占比）能被样本拉动——
    协议原生分为 11.40 的 Modbus，部署了 TLS 后有效分会明显上浮。
    """
    pairs = []
    # TLS 记录头：ContentType(1) Version(2) Length(2)
    pairs.append(("c", bytes([0x16, 0x03, 0x01, 0x00, 0x2A]) + bytes(range(0x2A))))  # ClientHello
    pairs.append(("s", bytes([0x16, 0x03, 0x03, 0x00, 0x24]) + bytes(range(0x24))))  # ServerHello...
    pairs.append(("s", bytes([0x14, 0x03, 0x03, 0x00, 0x01, 0x01])))                 # ChangeCipherSpec
    for i in range(12):
        body = bytes([0x17, 0x03, 0x03, 0x00, 0x28]) + bytes([(i * 7) % 256] * 0x28)
        pairs.append(("c" if i % 2 == 0 else "s", body))
    return build_pcap(pairs, 502, out)


def make_iec104_no_timetag(out: Path):
    """104 但全程不带 CP56Time2a 时标。

    用途：验证 L3（时间与会话基准）会被样本拉低——
    规范允许时标可选，实际部署不用时可审计性就低于规范上限。
    """
    pairs = [("c", apci_u(0x07)), ("s", apci_u(0x0B))]
    pairs.append(("c", apci_i(0, 0, asdu_simple(100, 6, 0))))
    pairs.append(("s", apci_i(0, 1, asdu_simple(100, 7, 0))))
    ns_s = 1
    for i in range(24):
        type_id = (1, 9, 13)[i % 3]  # 刻意不用 30/34 这类带时标类型
        pairs.append(("c", apci_i(i + 1, ns_s, asdu_simple(type_id, 3, 100 + i, timetag=False))))
        ns_s += 1
        if i % 8 == 7:
            pairs.append(("s", apci_s(ns_s)))
    return build_pcap(pairs, 2404, out)


def concat(target: Path, sources: list[Path]):
    """把多个 pcap 的帧拼成一个混合样本（验证协议识别不串味）。"""
    from scapy.all import rdpcap

    pkts = []
    t = 1_700_100_000.0
    for src in sources:
        for p in rdpcap(str(src)):
            p.time = t
            t += 0.01
            pkts.append(p)
    wrpcap(str(target), pkts)
    return target, len(pkts)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="samples")
    args = ap.parse_args()
    out = Path(args.out)

    made = [
        make_modbus_normal(out / "modbus_normal.pcap"),
        make_modbus_anomaly(out / "modbus_anomaly.pcap"),
        make_s7_normal(out / "s7comm_normal.pcap"),
        make_s7_anomaly(out / "s7comm_anomaly.pcap"),
        make_iec104_normal(out / "iec104_normal.pcap"),
        make_iec104_anomaly(out / "iec104_anomaly.pcap"),
    ]
    for path, n in made:
        print(f"  写入 {path}（{n} 帧）")

    variants = [
        make_modbus_tls(out / "modbus_tls.pcap"),
        make_iec104_no_timetag(out / "iec104_no_timetag.pcap"),
    ]
    for path, n in variants:
        print(f"  写入 {path}（{n} 帧，变体）")

    mixed, n = concat(out / "mixed.pcap", [p for p, _ in made])
    print(f"  写入 {mixed}（{n} 帧）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
