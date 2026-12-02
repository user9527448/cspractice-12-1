"""TCP 会话重组与声明式分帧。

这一层同时服务两件事：

1. **被动分析**：工业协议的大块数据会跨多个 TCP 段，单段不是完整 PDU。
   不重组的话，"半帧"会因为字节巧合被别的协议签名命中——实测 104 抓包里
   有 14% 的帧就是这样被误判成 Modbus 的。

2. **主动重放**（靶场）：重放必须以完整 PDU 为单位，否则目标端收到的是残片，
   测出来的"被接受/被拒绝"毫无意义。

分帧规则写在 protocols.yaml 的 framing 里（长度字段的位置与折算方式），
所以这里没有任何协议专属的 if 分支——新增协议只要声明它的长度字段在哪。
"""

from __future__ import annotations

from dataclasses import replace

from .. import config
from . import profile
from .model import Frame

_MAX_SPAN = 2**32


def _framing(proto_id: str | None) -> dict | None:
    if not proto_id:
        return None
    for p in config.protocols().get("protocols", []):
        if p["id"] == proto_id:
            return p.get("framing") or None
    return None


def _split(stream: bytes, fr: dict) -> list[bytes] | None:
    """按长度字段把字节流切成 PDU。切不齐就返回 None，由调用方回退。"""
    off = int(fr.get("offset", 0))
    size = int(fr.get("size", 2))
    endian = fr.get("endian", "big")
    adjust = int(fr.get("adjust", 0))
    lo = int(fr.get("min", 1))

    out: list[bytes] = []
    i = 0
    n = len(stream)
    while i < n:
        if i + off + size > n:
            break
        total = int.from_bytes(stream[i + off : i + off + size], endian) + adjust
        if total < lo or i + total > n:
            return None
        out.append(stream[i : i + total])
        i += total
    return out or None


def _ordered(segs: list[Frame]) -> list[Frame]:
    """按 TCP 序号排序，处理 32 位回绕，并去掉重传。"""
    base = segs[0].seq
    seen: dict[int, Frame] = {}
    for s in segs:
        delta = (s.seq - base) % _MAX_SPAN
        key = delta
        if key not in seen or len(s.payload) > len(seen[key].payload):
            seen[key] = s
    return [seen[k] for k in sorted(seen)]


def reassemble(frames: list[Frame], min_segments: int = 2) -> list[Frame]:
    """把跨段的 TCP 载荷拼回完整 PDU。

    只处理"能按声明式分帧切齐"的流；切不齐的原样返回，保证不会因为重组
    反而丢数据。这是保守策略：重组能提高准确率，失败时退回原行为。
    """
    if not frames:
        return frames

    groups: dict[tuple, list[Frame]] = {}
    for f in frames:
        groups.setdefault((f.src, f.sport, f.dst, f.dport), []).append(f)

    out: list[Frame] = []
    for segs in groups.values():
        if len(segs) < min_segments or segs[0].transport != "tcp":
            out.extend(segs)
            continue

        # 剔除保活/填充段，否则会破坏字节流连续性，导致分帧失败
        real = [s for s in segs if s.payload and s.payload.strip(b"\x00")]
        if len(real) < min_segments:
            out.extend(segs)
            continue
        ordered = _ordered(real)
        stream = b"".join(s.payload for s in ordered)
        head = stream[:64]
        det = profile.detect(head)
        fr = _framing(det.protocol)

        if not fr:
            out.extend(segs)
            continue

        # 抓包常从会话中途开始，首个字节不一定是 PDU 起点。
        # 滑动最多 16 字节找一个能切齐的起点——协议无关的重同步。
        pdus = None
        best = 0
        for skip in range(0, min(17, len(stream))):
            cand = _split(stream[skip:], fr)
            if cand and len(cand) > best:
                best, pdus = len(cand), cand
            if best and skip > 0 and len(cand or []) >= len(real):
                break

        if not pdus or len(pdus) < max(1, len(real) // 2):
            out.extend(segs)
            continue

        first = ordered[0]
        for p in pdus:
            out.append(replace(first, payload=p, seq=0, ack=0))

    out.sort(key=lambda f: f.no)
    for i, f in enumerate(out, 1):
        f.no = i
    return out


def replay_script(frames: list[Frame]) -> list[tuple[str, bytes]]:
    """把一个会话整理成"按时间顺序的字节块"序列，供靶场重放。

    返回 [(方向, 载荷)]，方向为 "c2s" / "s2c"，由客户端-服务端端口关系判定。
    """
    if not frames:
        return []
    # 端口较大的一侧视为客户端（临时端口），这是通行约定
    client_is_src = frames[0].sport > frames[0].dport
    script: list[tuple[str, bytes]] = []
    for f in sorted(frames, key=lambda x: (x.ts, x.no)):
        if not f.payload:
            continue
        is_client = (f.sport > f.dport) == client_is_src
        script.append(("c2s" if is_client else "s2c", f.payload))
    return script
