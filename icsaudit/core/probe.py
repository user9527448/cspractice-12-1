"""通用探针引擎：把捕获的会话重放到目标上，看它怎么反应。

设计前提（这是"测评系统"与"协议仿真器"的分界）：
  探针的**机制**协议无关——重放、变异、截断都是对字节流的操作；
  协议差异只体现在**载荷**上，而载荷直接取自抓包。
  所以新增一个协议不需要改这里任何一行代码。

判定同样是协议无关的差分探测：
  基线重放被接受 + 变异重放被拒  → 目标有完整性校验
  基线重放被接受 + 变异也被接受  → 没有校验
  基线重放就被拒                → 存在访问控制或目标不可达

安全约束：默认只发 30 个 PDU、单次超时 0.8 秒、只连不扫，
避免把"测评"变成"压测"。
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field

from .model import Frame
from .session import replay_script

MAX_PDUS = 30
TIMEOUT = 0.8


@dataclass(slots=True)
class Target:
    host: str
    port: int
    timeout: float = TIMEOUT
    max_pdus: int = MAX_PDUS

    @property
    def label(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass(slots=True)
class ProbeResult:
    probe: str
    sent: int = 0
    responded: int = 0
    closed: int = 0
    silent: int = 0
    error: str = ""
    evidence: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if self.error:
            return "error"
        if self.sent == 0:
            return "empty"
        if self.responded == 0 and self.closed == 0:
            return "silent"
        if self.responded >= max(1, self.sent * 0.6):
            return "accepted"
        if self.closed >= max(1, self.sent * 0.6):
            return "rejected"
        return "mixed"


# --------------------------------------------------------------------- 载荷变换


def _mutate(payload: bytes) -> bytes:
    """翻转载荷中段的一个字节。

    避开首字节：很多协议的首字节是起始符/长度，改它测的是分帧健壮性而不是
    完整性。这里只想回答"改一个字节，收方还认不认"。
    """
    if len(payload) < 4:
        return payload
    i = len(payload) // 2
    return payload[:i] + bytes([payload[i] ^ 0xFF]) + payload[i + 1 :]


def _truncate(payload: bytes) -> bytes:
    """截掉尾部的 1/4，测边界检查。"""
    if len(payload) < 8:
        return payload
    return payload[: len(payload) - max(1, len(payload) // 4)]


TRANSFORMS = {
    "replay": lambda b: b,
    "mutate": _mutate,
    "truncate": _truncate,
}


# ------------------------------------------------------------------------- 执行


def _talk(target: Target, pdus: list[bytes], transform) -> ProbeResult:
    res = ProbeResult(probe="")
    if not pdus:
        res.error = "样本中没有可重放的客户端报文"
        return res

    try:
        sock = socket.create_connection((target.host, target.port), timeout=target.timeout)
    except OSError as exc:
        res.error = f"连接失败：{exc}"
        return res

    sock.settimeout(target.timeout)
    try:
        for pdu in pdus[: target.max_pdus]:
            body = transform(pdu)
            if not body:
                continue
            try:
                sock.sendall(body)
            except OSError:
                res.closed += 1
                break
            res.sent += 1
            try:
                data = sock.recv(4096)
            except TimeoutError:
                res.silent += 1
                continue
            except OSError:
                res.closed += 1
                break
            if data:
                res.responded += 1
            else:
                res.closed += 1
                break
    finally:
        try:
            sock.close()
        except OSError:  # pragma: no cover
            pass

    res.evidence = [
        f"发送 {res.sent} 个 PDU：应答 {res.responded}、断开 {res.closed}、静默 {res.silent}"
    ]
    return res


def client_pdus(frames: list[Frame]) -> list[bytes]:
    """从会话里取出客户端方向、且已重组成完整 PDU 的载荷。"""
    script = replay_script(frames)
    return [body for direction, body in script if direction == "c2s" and body]


def run(frames: list[Frame], target: Target) -> dict:
    """跑一组探针并给出差分结论。"""
    pdus = client_pdus(frames)
    out: dict = {
        "target": target.label,
        "pdus": len(pdus),
        "probes": {},
        "verdict": {},
        "active_scores": {},
        "evidence": {},
    }
    if not pdus:
        out["error"] = "样本中没有可重放的客户端报文（可能是单向抓包）"
        return out

    for name, fn in TRANSFORMS.items():
        r = _talk(target, pdus, fn)
        r.probe = name
        out["probes"][name] = r

    base = out["probes"]["replay"]
    mut = out["probes"]["mutate"]

    # 差分结论 → 指标分（0-4）。只给能被这一步真正证实的项，
    # A3 认证覆盖面需要协议语义（哪条是写操作），这里不下结论。
    if base.verdict == "accepted":
        out["verdict"]["replay"] = "重放被接受 → 无有效抗重放"
        out["active_scores"]["I2"] = 1
        out["evidence"]["I2"] = [
            f"主动验证：原样重放 {base.responded}/{base.sent} 条被接受，未见重放防护"
        ]
    elif base.verdict == "rejected":
        out["verdict"]["replay"] = "重放被拒绝 → 存在防护"
        out["active_scores"]["I2"] = 3
        out["evidence"]["I2"] = [
            f"主动验证：原样重放即被拒绝（断开 {base.closed}/{base.sent}），存在重放或会话防护"
        ]
    else:
        out["verdict"]["replay"] = f"结果不明确（{base.verdict}）"

    if base.verdict == "accepted" and mut.verdict in ("accepted", "mixed"):
        out["verdict"]["mutate"] = "改字节仍被接受 → 无完整性校验"
        out["active_scores"]["I1"] = 1
        out["evidence"]["I1"] = [
            f"主动验证：篡改 1 字节后仍有 {mut.responded} 条被接受，说明未做完整性校验"
        ]
    elif base.verdict == "accepted" and mut.verdict == "rejected":
        out["verdict"]["mutate"] = "改字节被拒 → 存在完整性校验"
        out["active_scores"]["I1"] = 2
        out["evidence"]["I1"] = [
            f"主动验证：篡改 1 字节即被拒绝（断开 {mut.closed}/{mut.sent}），存在完整性校验"
        ]

    return out
