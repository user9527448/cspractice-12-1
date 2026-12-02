"""协议识别层。

识别规则不再硬编码在这里，而是由 data/protocols.yaml 声明、profile 模块求值。
本文件只负责分派：有专用解析器的走解析器，没有解析器的落到通用结构推断，
两者都不认的进 unknown 桶——仍然出报告，只是覆盖度低。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import generic, profile  # noqa: F401 - generic 供外部按需引用
from .model import Frame, ParsedFrame
from .parsers import iec104, modbus, s7comm

PARSERS = {
    "modbus": modbus.parse,
    "s7comm": s7comm.parse,
    "iec104": iec104.parse,
}

ACCEPT_THRESHOLD = profile.threshold()


def is_noise(b: bytes) -> bool:
    """TCP 保活/填充/重传残片：全零或过短。

    不加这道判断，6 字节全零包会被 Modbus 的宽松签名命中（协议标识 0000 +
    长度自洽 = 0.8 分），真实 104 抓包里就这样凭空多出 11 帧"Modbus"。
    """
    if len(b) < 6:
        return True
    return not b.strip(b"\x00")


def is_tls(b: bytes) -> bool:
    """识别 TLS 记录层：ContentType(0x14-0x17) + 版本 0x03 0x0x。"""
    if len(b) < 5:
        return False
    return 0x14 <= b[0] <= 0x17 and b[1] == 0x03 and b[2] in (0x00, 0x01, 0x02, 0x03, 0x04)


def detect_payload(payload: bytes, sport: int = 0, dport: int = 0) -> profile.Detection:
    return profile.detect(payload, sport, dport)


@dataclass(slots=True)
class ClassifyResult:
    by_protocol: dict[str, list[ParsedFrame]] = field(default_factory=dict)
    raw_protocols: dict[str, list[Frame]] = field(default_factory=dict)
    tls_frames: list[Frame] = field(default_factory=list)
    unknown: list[Frame] = field(default_factory=list)
    port_hits: int = 0

    @property
    def total(self) -> int:
        return (
            sum(len(v) for v in self.by_protocol.values())
            + sum(len(v) for v in self.raw_protocols.values())
            + len(self.tls_frames)
            + len(self.unknown)
        )


def classify(frames: list[Frame]) -> ClassifyResult:
    """逐帧判定协议，按协议分组。"""
    ids = list(profile.by_id())
    result = ClassifyResult({k: [] for k in ids}, {k: [] for k in ids})

    for fr in frames:
        if not fr.payload:
            result.unknown.append(fr)
            continue

        if is_noise(fr.payload):
            result.unknown.append(fr)
            continue

        if is_tls(fr.payload):
            result.tls_frames.append(fr)
            continue

        det = profile.detect(fr.payload, fr.sport, fr.dport)
        if det.protocol is None:
            result.unknown.append(fr)
            continue
        if det.confidence < ACCEPT_THRESHOLD:
            result.port_hits += 1

        prof = profile.by_id()[det.protocol]
        if not prof.has_parser:
            # 有画像但没有专用解析器：保留原始帧，交给通用结构推断
            result.raw_protocols[det.protocol].append(fr)
            continue

        parser = PARSERS.get(prof.parser)
        fields, error = None, None
        if parser is None:  # pragma: no cover - 配置错误
            error = f"解析器 {prof.parser} 未实现"
        else:
            try:
                fields = parser(fr.payload)
            except Exception as exc:  # noqa: BLE001 - 单帧失败不中断整批
                error = f"{type(exc).__name__}: {exc}"
            if fields is None and error is None:
                error = "字段不足，无法解析"

        result.by_protocol[det.protocol].append(
            ParsedFrame(frame=fr, protocol=det.protocol, fields=fields or {}, error=error)
        )

    return result


def n_tls_for(protocol_id: str, result: ClassifyResult) -> int:
    """只统计落在该协议端口上的 TLS 帧。"""
    prof = profile.by_id().get(protocol_id)
    ports = set(prof.ports) if prof else set()
    if not ports:
        return 0
    return sum(1 for f in result.tls_frames if f.sport in ports or f.dport in ports)
