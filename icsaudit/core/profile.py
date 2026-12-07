"""协议画像：声明式的识别规则与能力基线。

这一层是"体系"与"工具"的分界：
  - 指标（12 项）与判定方法（规则）是体系，写在代码与 rubric.yaml 里；
  - 具体协议只是被代入的对象，写在 protocols.yaml 与 spec_kb.yaml 里。

所以新增一个工控协议，是加两段 YAML，不是加一个 if 分支。
没有专用解析器的协议会自动落到通用结构推断（generic.py），
能在 12 项里测出多少算多少，并如实报告覆盖度。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache

from .. import config


@dataclass(slots=True)
class ProtocolProfile:
    id: str
    name: str
    short: str
    ports: list[int]
    parser: str
    transport: str = "tcp"
    signature: list[dict] = field(default_factory=list)
    min_bytes: int = 0

    @property
    def has_parser(self) -> bool:
        return bool(self.parser)


@dataclass(slots=True)
class Detection:
    protocol: str | None
    confidence: float
    scores: dict[str, float] = field(default_factory=dict)
    reason: str = ""


@lru_cache(maxsize=1)
def load() -> list[ProtocolProfile]:
    cfg = config.protocols()
    out: list[ProtocolProfile] = []
    for p in cfg.get("protocols", []):
        out.append(
            ProtocolProfile(
                id=p["id"],
                name=p.get("name", p["id"]),
                short=p.get("short", p["id"]),
                ports=[int(x) for x in (p.get("ports") or [])],
                parser=p.get("parser") or "",
                transport=p.get("transport", "tcp"),
                signature=list(p.get("signature") or []),
            )
        )
    return out


def threshold() -> float:
    try:
        return float(config.protocols().get("threshold", 0.60))
    except Exception:  # noqa: BLE001
        return 0.60


@lru_cache(maxsize=1)
def by_id() -> dict[str, ProtocolProfile]:
    return {p.id: p for p in load()}


@lru_cache(maxsize=1)
def port_map() -> dict[int, str]:
    out: dict[int, str] = {}
    for p in load():
        for port in p.ports:
            out[port] = p.id
    return out


def _hex(b: bytes) -> str:
    return b.hex()


def _rule_ok(payload: bytes, rule: dict) -> bool | None:
    """返回 True/False；条件不满足时返回 None（该规则不适用，不计权重）。"""
    for cond in rule.get("when") or []:
        off = int(cond.get("offset", 0))
        val = str(cond.get("value", "")).lower()
        size = len(val) // 2
        if off + size > len(payload) or _hex(payload[off : off + size]) != val:
            return None

    op = rule.get("op")
    off = int(rule.get("offset", 0))

    if op == "equals":
        val = str(rule.get("value", "")).lower()
        size = len(val) // 2
        if size == 0 or off + size > len(payload):
            return False
        return _hex(payload[off : off + size]) == val

    if op == "in_range":
        size = int(rule.get("size", 1))
        if off + size > len(payload):
            return False
        value = int.from_bytes(payload[off : off + size], rule.get("endian", "big"))
        return int(rule.get("low", 0)) <= value <= int(rule.get("high", 255))

    if op == "length_match":
        size = int(rule.get("size", 2))
        if off + size > len(payload):
            return False
        declared = int.from_bytes(payload[off : off + size], rule.get("endian", "big"))
        expect = len(payload) - int(rule.get("adjust", 0))
        return abs(declared - expect) <= int(rule.get("tol", 0))

    if op == "mask_in":
        if off >= len(payload):
            return False
        masked = payload[off] & int(rule.get("mask", 0xFF))
        return masked in [int(v) for v in (rule.get("values") or [])]

    return False  # pragma: no cover - 未知 op 视为不匹配


def eval_signature(payload: bytes, rules: list[dict]) -> tuple[float, list[str]]:
    """逐条匹配签名规则，返回（置信分, 命中说明）。"""
    score = 0.0
    notes: list[str] = []
    for rule in rules:
        ok = _rule_ok(payload, rule)
        # 必要条件不满足 → 直接判 0，不再看权重累加。
        # 没有这条，Modbus 的"协议标识=0000"会命中 104 的首帧，把 104 分走。
        if rule.get("required") and ok is False:
            return 0.0, []
        if ok is True:
            score += float(rule.get("weight", 0))
            note = rule.get("note")
            if note:
                notes.append(str(note))
    return score, notes


# 端口不符时的额外门槛：只靠特征巧合不得断言协议
OFFPORT_NEED = 0.90


def detect(payload: bytes, sport: int = 0, dport: int = 0) -> Detection:
    """先看深度特征，特征不足再看端口。

    端口不符时把门槛抬到 0.90：真实抓包里协议跑在非标准端口是有的，
    不能一律否决；但 0.6~0.9 的"凑巧命中"必须压掉——
    用 EtherNet/IP 的样本实测，原来的 0.6 门槛会把它误判成 Modbus 与 S7comm。
    """
    th = threshold()
    scores: dict[str, float] = {}
    needs: dict[str, float] = {}
    reasons: dict[str, list[str]] = {}

    plen = len(payload)
    for p in load():
        # 长度闸门：短帧上的字节巧合最容易造成误判，先按协议最小报文长度挡掉
        if p.min_bytes and plen < p.min_bytes:
            scores[p.id] = 0.0
            needs[p.id] = th
            reasons[p.id] = [f"长度 {plen} < 最小 {p.min_bytes}"]
            continue
        s, notes = eval_signature(payload, p.signature)
        port_known = bool(sport or dport)
        # 调用方没给端口信息时不加罚，只有在明确知道端口不符时才抬门槛
        port_ok = ((not p.ports) or (not port_known)
                   or (sport in p.ports) or (dport in p.ports))
        scores[p.id] = s
        needs[p.id] = th if port_ok else max(th, OFFPORT_NEED)
        reasons[p.id] = notes

    if scores:
        best = max(scores, key=lambda k: scores[k])
        if scores[best] >= needs[best]:
            why = "；".join(reasons[best]) or "特征命中"
            if needs[best] > th:
                why += f"（端口之外的高置信命中，需 ≥{OFFPORT_NEED:.2f}）"
            return Detection(best, min(1.0, scores[best]), scores, why)

    ports = port_map()
    for port in (dport, sport):
        if port in ports:
            hinted = ports[port]
            return Detection(hinted, 0.40, scores, f"仅端口 {port} 提示，特征不足")

    return Detection(None, 0.0, scores, "无匹配特征")
