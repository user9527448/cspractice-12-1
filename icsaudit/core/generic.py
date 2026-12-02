"""通用结构推断：给没有专用解析器的协议兜底。

为什么需要这一层：题目要求的是"测评体系"，任何工控协议放进来都要能测。
但不可能为每个协议手写解析器。所以退一步——
用**与协议无关的结构特征**把能测的项测出来，测不出的如实标 N/A。

能推断的（结构可见）：
  E2 实际加密率   —— TLS 记录识别，与协议无关
  I2 序号强度     —— 在报文中寻找跨帧单调递增的 1/2/4 字节字段
  L3 时间基准     —— 寻找取值范围落在合理年代的 4 字节时间戳
推不出的（需要协议语义）：
  A1/A2/A3 认证类 —— 必须有协议知识或主动探测
  I1/I3 完整性    —— 无法在不知道格式的前提下判断"这一串是不是校验字段"
  L1 主体 / L2 结构化 —— 需要知道字段语义
"""

from __future__ import annotations

import time

from .model import Frame

# 4 字节时间戳的合理区间：2000-01-01 ~ 2035-01-01
_TS_LO = 946684800
_TS_HI = 2051222400


def _flows(frames: list[Frame]) -> dict[tuple, list[bytes]]:
    out: dict[tuple, list[bytes]] = {}
    for f in frames:
        out.setdefault((f.src, f.sport, f.dst, f.dport), []).append(f.payload)
    return out


def _monotonic(values: list[int]) -> float:
    if len(values) < 2:
        return 1.0
    inc = sum(1 for a, b in zip(values, values[1:], strict=False) if b >= a)
    return inc / (len(values) - 1)


def _find_sequence(flows: dict[tuple, list[bytes]], max_off: int = 16) -> dict:
    """在报文里找最像"序号"的字段。

    不追求找到语义上的序号，只找"跨帧单调、取值有变化"的定长字段，
    作为抗重放能力的弱证据。找不到就如实返回 seq_present=False。
    """
    best = {"width": 0, "mono": 0.0, "streams": 0}
    best_key = None

    for width in (2, 4):
        for off in range(0, max_off + 1):
            samples: list[list[int]] = []
            for payloads in flows.values():
                vals = [
                    int.from_bytes(p[off : off + width], "big")
                    for p in payloads
                    if len(p) >= off + width
                ]
                if len(vals) >= 4:
                    samples.append(vals)
            if not samples:
                continue

            total = sum(len(v) for v in samples)
            distinct = len({x for v in samples for x in v})
            if distinct < 3:
                continue
            mono = sum(_monotonic(v) * len(v) for v in samples) / total
            # 单调性与取值变化都要好，才算候选；避免把常量字段当成序号
            quality = mono * min(1.0, distinct / max(total * 0.5, 1))
            if quality > best["mono"]:
                best = {"width": width, "mono": round(mono, 4), "streams": len(samples)}
                best_key = (width, off)

    if best_key is None:
        return {"seq_present": False, "seq_bitwidth": 0, "seq_monotonic": 0.0, "seq_streams": 0}
    return {
        "seq_present": True,
        "seq_bitwidth": best["width"],
        "seq_monotonic": best["mono"],
        "seq_streams": best["streams"],
        "seq_offset": best_key[1],
    }


def _has_timestamp(frames: list[Frame], max_off: int = 24) -> bool:
    """找有没有取值落在 2000–2035 年间的 4 字节时间戳。"""
    now = int(time.time())
    for f in frames[:200]:
        p = f.payload
        for off in range(0, min(max_off, max(len(p) - 4, 0)) + 1):
            for endian in ("big", "little"):
                v = int.from_bytes(p[off : off + 4], endian)
                if _TS_LO <= v <= _TS_HI or 0 < now - v < 365 * 86400 * 40:
                    return True
    return False


def infer(frames: list[Frame], n_tls: int = 0) -> dict:
    """把一批报文折算成与协议无关的特征集。"""
    decoded = [f for f in frames if len(f.payload) >= 6]
    n = len(frames) + n_tls
    flows = _flows(decoded)

    feats: dict = {
        "inferred": True,
        "n_frames": len(frames),
        "n_decoded": len(decoded),
        "n_tls_frames": n_tls,
        "enc_ratio": (n_tls / n) if n else 0.0,
        "n_write_ops": 0,
        "n_guarded_ops": 0,
        "ack_observed": False,
        "device_scope": False,
        "account_scope": False,
        "audit_fields": [],
        "audit_tier": 0,
        "header_integrity_level": 0,
        "has_session_state": False,
    }
    feats.update(_find_sequence(flows))
    feats["has_timetag"] = _has_timestamp(decoded)
    feats["time_fields"] = ["时间戳字段（结构推断）"] if feats["has_timetag"] else []
    return feats
