"""输入适配层。

支持 4 类输入，现场拿到什么都尽量能读：
  1. .pcap        —— 最常见
  2. .pcapng      —— Wireshark 默认保存格式
  3. .txt/.hex    —— 纯十六进制文本（机考很可能只给这个）
  4. .csv         —— 字段表（时间,源,目的,载荷）

统一归一化为 Frame 列表，上层不关心文件格式。
"""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path

from ..core.model import Frame

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "pcap",
    b"\xa1\xb2\xc3\xd4": "pcap",
    b"\x4d\x3c\xb2\xa1": "pcap",
    b"\xa1\xb2\x3c\x4d": "pcap",
    b"\x0a\x0d\x0d\x0a": "pcapng",
}

_HEX_CLEAN = re.compile(r"[^0-9a-fA-F]")


class AdapterError(ValueError):
    """输入无法解析。"""


def sniff_format(path: Path) -> str:
    """按魔数判断格式；判断不出再看扩展名。"""
    try:
        with path.open("rb") as fh:
            head = fh.read(4)
    except OSError as exc:  # pragma: no cover - 文件系统异常
        raise AdapterError(f"无法读取 {path}：{exc}") from exc

    if head in _PCAP_MAGICS:
        return _PCAP_MAGICS[head]
    if head[:1] == b"\x0a":
        return "pcapng"

    suffix = path.suffix.lower()
    if suffix in (".pcap", ".cap"):
        return "pcap"
    if suffix == ".pcapng":
        return "pcapng"
    if suffix == ".csv":
        return "csv"
    return "hex"


def load_frames(path: str | Path, proto_ports: dict[int, str] | None = None) -> list[Frame]:
    """读取一个样本文件，返回 Frame 列表。"""
    p = Path(path)
    if not p.exists():
        raise AdapterError(f"文件不存在：{p}")
    if p.stat().st_size == 0:
        raise AdapterError(f"文件为空：{p}")

    fmt = sniff_format(p)
    if fmt in ("pcap", "pcapng"):
        return _load_capture(p)
    if fmt == "csv":
        return _load_csv(p)
    return _load_hex(p)


# --------------------------------------------------------------------------- pcap


def _extract(pkt, no: int) -> Frame | None:
    """从 scapy 包里抽出 (五元组, 载荷)。

    注意：必须让 scapy 认识链路层类型（linktype 1 = Ethernet）。
    只导入 inet/inet6 而不导入 l2，PcapReader 会把整帧当 Raw 返回，
    后续所有协议识别都会归零——这个坑踩过一次。
    """
    from scapy.all import IP, TCP, UDP, Ether, IPv6, Raw  # noqa: F401 - Ether 用于注册 l2types

    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if ip is None:
        raw = pkt.getlayer(Raw)
        if raw is None:
            return None
        data = bytes(raw)
        if not data:
            return None
        return Frame(no=no, ts=float(getattr(pkt, "time", 0.0)), src="?", dst="?",
                     sport=0, dport=0, payload=data, transport="raw")

    src, dst = str(getattr(ip, "src", "?")), str(getattr(ip, "dst", "?"))

    tcp = pkt.getlayer(TCP)
    if tcp is not None:
        return Frame(no=no, ts=float(getattr(pkt, "time", 0.0)), src=src, dst=dst,
                     sport=int(tcp.sport), dport=int(tcp.dport),
                     payload=bytes(tcp.payload), transport="tcp",
                     seq=int(getattr(tcp, "seq", 0) or 0),
                     ack=int(getattr(tcp, "ack", 0) or 0),
                     flags=str(getattr(tcp, "flags", "")))

    udp = pkt.getlayer(UDP)
    if udp is not None:
        return Frame(no=no, ts=float(getattr(pkt, "time", 0.0)), src=src, dst=dst,
                     sport=int(udp.sport), dport=int(udp.dport),
                     payload=bytes(udp.payload), transport="udp")

    return Frame(no=no, ts=float(getattr(pkt, "time", 0.0)), src=src, dst=dst,
                 sport=0, dport=0, payload=bytes(ip.payload), transport="ip")


def _load_capture(path: Path) -> list[Frame]:
    # 必须从 scapy.all 导入：它会注册 l2types（linktype 1 = Ethernet）。
    # 只导入 scapy.utils.PcapReader 的话，链路层类型未知，整帧会被当 Raw 返回，
    # 所有协议识别都会归零——这个坑踩过一次，已记入纠错报告。
    from scapy.all import PcapNgReader, PcapReader

    fmt = sniff_format(path)
    reader_cls = PcapNgReader if fmt == "pcapng" else PcapReader

    frames: list[Frame] = []
    reader = None
    try:
        reader = reader_cls(str(path))
        for no, pkt in enumerate(reader, 1):
            frame = _extract(pkt, no)
            if frame is not None and frame.payload:
                frames.append(frame)
    except Exception as exc:  # noqa: BLE001 - 损坏文件要给出可读错误
        raise AdapterError(f"解析 {path.name} 失败：{exc}") from exc
    finally:
        if reader is not None:
            try:
                reader.close()
            except Exception:  # noqa: BLE001, S110
                pass

    if not frames:
        raise AdapterError(f"{path.name} 中未发现带载荷的 IP 报文")
    return frames


# ---------------------------------------------------------------------------- hex


def _parse_hex_blob(text: str) -> bytes | None:
    cleaned = _HEX_CLEAN.sub("", text)
    if len(cleaned) < 2:
        return None
    if len(cleaned) % 2 == 1:
        cleaned = cleaned[:-1]
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        return None


def _load_hex(path: Path) -> list[Frame]:
    text = path.read_text(encoding="utf-8", errors="replace")

    lines = [ln.strip() for ln in text.splitlines()]
    meaningful = [ln for ln in lines if ln and not ln.startswith(("#", "//"))]
    if not meaningful:
        raise AdapterError(f"{path.name} 中没有可解析的内容")

    frames: list[Frame] = []
    for no, line in enumerate(meaningful, 1):
        src, dst, ts, blob = "?", "?", 0.0, line

        # 支持 "时间,源,目的,十六进制" 或 "源|目的|十六进制"
        if "," in line:
            parts = [p.strip() for p in line.split(",")]
            blob = parts[-1]
            if len(parts) >= 2:
                src = parts[1] if len(parts) >= 3 else parts[0]
            if len(parts) >= 3:
                dst = parts[2]
            try:
                ts = float(parts[0])
            except ValueError:
                ts = 0.0
        elif "|" in line:
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 3:
                src, dst, blob = parts[0], parts[1], "|".join(parts[2:])

        payload = _parse_hex_blob(blob)
        if not payload:
            continue
        frames.append(
            Frame(no=no, ts=ts, src=src, dst=dst, sport=0, dport=0,
                  payload=payload, transport="hex")
        )

    if not frames:
        raise AdapterError(f"{path.name} 中未找到有效的十六进制报文")

    # 若整份文本其实是一整帧（无换行/无分隔符），退化为单帧
    if len(frames) == 1 and len(frames[0].payload) > 2048:
        blob = _parse_hex_blob(text)
        if blob:
            frames = [Frame(no=1, ts=0.0, src="?", dst="?", sport=0, dport=0, payload=blob)]
    return frames


# ---------------------------------------------------------------------------- csv

_TS_KEYS = ("ts", "time", "timestamp", "时间", "时刻")
_SRC_KEYS = ("src", "source", "源", "源ip", "源地址")
_DST_KEYS = ("dst", "dest", "destination", "目的", "目的ip", "目的地址")
_PAYLOAD_KEYS = ("payload", "data", "hex", "raw", "报文", "载荷", "数据")


def _pick(header: list[str], keys: tuple[str, ...]) -> int | None:
    lowered = [h.strip().lower() for h in header]
    for idx, name in enumerate(lowered):
        if name in keys:
            return idx
    for idx, name in enumerate(lowered):
        if any(k in name for k in keys):
            return idx
    return None


def _load_csv(path: Path) -> list[Frame]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    sample = raw[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel

    reader = csv.reader(io.StringIO(raw), dialect)
    rows = [r for r in reader if r and any(c.strip() for c in r)]
    if not rows:
        raise AdapterError(f"{path.name} 为空")

    header = rows[0]
    i_ts, i_src = _pick(header, _TS_KEYS), _pick(header, _SRC_KEYS)
    i_dst, i_pay = _pick(header, _DST_KEYS), _pick(header, _PAYLOAD_KEYS)

    if i_pay is None:
        # 无表头：把最后一列当载荷
        i_pay = len(header) - 1
        body = rows
    else:
        body = rows[1:]

    frames: list[Frame] = []
    for no, row in enumerate(body, 1):
        if i_pay >= len(row):
            continue
        payload = _parse_hex_blob(row[i_pay])
        if not payload:
            continue
        ts = 0.0
        if i_ts is not None and i_ts < len(row):
            try:
                ts = float(row[i_ts])
            except ValueError:
                ts = 0.0
        frames.append(
            Frame(
                no=no,
                ts=ts,
                src=row[i_src] if i_src is not None and i_src < len(row) else "?",
                dst=row[i_dst] if i_dst is not None and i_dst < len(row) else "?",
                sport=0,
                dport=0,
                payload=payload,
                transport="csv",
            )
        )

    if not frames:
        raise AdapterError(f"{path.name} 中未找到有效的十六进制载荷列")
    return frames


def load_many(paths: list[str | Path]) -> list[Frame]:
    """读取多个文件并拼接，帧号连续重排。"""
    out: list[Frame] = []
    for p in paths:
        for fr in load_frames(p):
            fr.no = len(out) + 1
            out.append(fr)
    if not out:
        raise AdapterError("没有读到任何报文")
    return out
