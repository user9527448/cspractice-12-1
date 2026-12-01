"""协议识别层。

双判据：深度特征（首选）+ 端口（兜底）。
只看端口会被"改端口"绕过，只看特征在截断报文上会失灵，所以两者结合。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import Frame, ParsedFrame
from .parsers import iec104, modbus, s7comm

PARSERS = {
    "modbus": modbus.parse,
    "s7comm": s7comm.parse,
    "iec104": iec104.parse,
}

PORT_HINT = {502: "modbus", 102: "s7comm", 2404: "iec104"}

ACCEPT_THRESHOLD = 0.60


@dataclass(slots=True)
class Detection:
    protocol: str | None
    confidence: float
    scores: dict[str, float] = field(default_factory=dict)
    reason: str = ""


def _modbus_sig(b: bytes) -> tuple[float, str]:
    if len(b) < 8:
        return 0.0, "长度不足"
    s = 0.0
    why = []
    if b[2:4] == b"\x00\x00":
        s += 0.50
        why.append("MBAP 协议标识=0")
    else:
        return 0.0, "协议标识非 0"
    declared = int.from_bytes(b[4:6], "big")
    if abs(declared - (len(b) - 6)) <= 1:
        s += 0.30
        why.append("长度字段自洽")
    fc = b[7]
    if 1 <= fc <= 127 or 0x81 <= fc <= 0xFF:
        s += 0.20
        why.append(f"功能码 0x{fc:02X}")
    return s, "；".join(why)


def _s7_sig(b: bytes) -> tuple[float, str]:
    if len(b) < 7:
        return 0.0, "长度不足"
    if b[0] != 0x03 or b[1] not in (0x00, 0x01):
        return 0.0, "非 TPKT v3"
    s = 0.40
    why = ["TPKT v3"]
    tpkt_len = int.from_bytes(b[2:4], "big")
    if tpkt_len <= len(b) and tpkt_len >= 7:
        s += 0.20
        why.append("TPKT 长度自洽")
    cotp = b[5]
    if cotp in (0xE0, 0xD0, 0xF0):
        s += 0.20
        why.append(f"COTP 0x{cotp:02X}")
        if cotp == 0xF0 and len(b) > 8 and b[7] == 0x32:
            s += 0.20
            why.append("S7 协议标识 0x32")
    return s, "；".join(why)


def _iec104_sig(b: bytes) -> tuple[float, str]:
    if len(b) < 6 or b[0] != 0x68:
        return 0.0, "非 0x68 起始"
    s = 0.40
    why = ["起始符 0x68"]
    if b[1] == len(b) - 2:
        s += 0.30
        why.append("APDU 长度自洽")
    c0 = b[2]
    if c0 & 0x01 == 0:
        s += 0.20
        why.append("I 格式")
        if len(b) >= 12:
            s += 0.10
            why.append(f"ASDU 类型 {b[6]}")
    elif c0 == 0x01:
        s += 0.20
        why.append("S 格式")
    elif c0 & 0x03 == 0x03:
        s += 0.20
        why.append(f"U 格式 0x{c0:02X}")
    return s, "；".join(why)


_SIGS = {"modbus": _modbus_sig, "s7comm": _s7_sig, "iec104": _iec104_sig}


def is_tls(b: bytes) -> bool:
    """识别 TLS 记录层：ContentType(0x14-0x17) + 版本 0x03 0x0x。"""
    if len(b) < 5:
        return False
    return 0x14 <= b[0] <= 0x17 and b[1] == 0x03 and b[2] in (0x00, 0x01, 0x02, 0x03, 0x04)


def detect_payload(payload: bytes, sport: int = 0, dport: int = 0) -> Detection:
    """对单帧载荷做协议判定。"""
    scores: dict[str, float] = {}
    reasons: dict[str, str] = {}
    for key, fn in _SIGS.items():
        score, why = fn(payload)
        scores[key] = score
        reasons[key] = why

    best = max(scores, key=lambda k: scores[k])
    best_score = scores[best]

    if best_score >= ACCEPT_THRESHOLD:
        return Detection(best, min(1.0, best_score), scores, reasons[best])

    # 特征不足时看端口
    for port in (dport, sport):
        if port in PORT_HINT:
            hinted = PORT_HINT[port]
            return Detection(hinted, 0.40, scores, f"仅端口 {port} 提示，特征不足")

    return Detection(None, 0.0, scores, "无匹配特征")


@dataclass(slots=True)
class ClassifyResult:
    by_protocol: dict[str, list[ParsedFrame]] = field(default_factory=dict)
    tls_frames: list[Frame] = field(default_factory=list)
    unknown: list[Frame] = field(default_factory=list)
    port_hits: int = 0

    @property
    def total(self) -> int:
        return sum(len(v) for v in self.by_protocol.values()) + len(self.tls_frames) + len(self.unknown)


def classify(frames: list[Frame]) -> ClassifyResult:
    """逐帧判定协议并解析，结果按协议分组。"""
    result = ClassifyResult({k: [] for k in PARSERS})
    for fr in frames:
        if not fr.payload:
            result.unknown.append(fr)
            continue

        if is_tls(fr.payload):
            result.tls_frames.append(fr)
            continue

        det = detect_payload(fr.payload, fr.sport, fr.dport)
        if det.protocol is None:
            result.unknown.append(fr)
            continue
        if det.confidence < ACCEPT_THRESHOLD:
            result.port_hits += 1

        fields = None
        error = None
        try:
            fields = PARSERS[det.protocol](fr.payload)
        except Exception as exc:  # noqa: BLE001 - 单帧解析失败不应中断整批
            error = f"{type(exc).__name__}: {exc}"

        if fields is None and error is None:
            error = "字段不足，无法解析"

        result.by_protocol[det.protocol].append(
            ParsedFrame(frame=fr, protocol=det.protocol, fields=fields or {}, error=error)
        )
    return result
