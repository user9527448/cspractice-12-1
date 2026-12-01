"""特征抽取层。

把三协议解析出的字段折算成一组"可观测量"，供 rubric 的判定规则消费。
设计原则：这一层只描述"看到了什么"，不做打分；打分全部交给 rubric。
"""

from __future__ import annotations

from .detect import ClassifyResult
from .model import Frame, ParsedFrame

PROTO_PORTS = {
    "modbus": {502},
    "s7comm": {102},
    "iec104": {2404},
}


def _seq_monotonic(values: list[int]) -> float:
    """非降序比例。请求/响应成对出现时会重复，用非降序而非严格递增。"""
    if len(values) < 2:
        return 1.0
    inc = sum(1 for a, b in zip(values, values[1:], strict=False) if b >= a)
    return inc / (len(values) - 1)


def _sessions(parsed: list[ParsedFrame]) -> int:
    keys: set[tuple] = set()
    for p in parsed:
        f = p.frame
        end = ((f.src, f.sport), (f.dst, f.dport))
        keys.add(tuple(sorted(end)))
    return len(keys)


def _tls_for(key: str, tls_frames: list[Frame]) -> int:
    ports = PROTO_PORTS.get(key, set())
    n = 0
    for fr in tls_frames:
        if fr.sport in ports or fr.dport in ports:
            n += 1
    return n


def build(key: str, result: ClassifyResult) -> dict:
    """为某个协议构建特征字典。"""
    parsed = result.by_protocol.get(key, [])
    ok = [p for p in parsed if p.ok]
    n_tls = _tls_for(key, result.tls_frames)

    feats: dict = {
        "protocol": key,
        "n_frames": len(parsed),
        "n_decoded": len(ok),
        "n_sessions": _sessions(ok),
        "n_tls_frames": n_tls,
        "parse_errors": len(parsed) - len(ok),
    }

    if feats["n_frames"] + n_tls == 0:
        feats.update(_empty_feats())
        return feats

    feats["enc_ratio"] = n_tls / (feats["n_frames"] + n_tls) if (feats["n_frames"] + n_tls) else 0.0

    if key == "modbus":
        feats.update(_modbus_feats(ok))
    elif key == "s7comm":
        feats.update(_s7_feats(ok))
    elif key == "iec104":
        feats.update(_iec104_feats(ok))
    else:  # pragma: no cover - 由调用方限定
        feats.update(_empty_feats())

    return feats


def _empty_feats() -> dict:
    return {
        "enc_ratio": 0.0,
        "n_write_ops": 0,
        "n_guarded_ops": 0,
        "seq_present": False,
        "seq_bitwidth": 0,
        "seq_monotonic": 0.0,
        "ack_observed": False,
        "header_integrity_level": 0,
        "device_scope": False,
        "account_scope": False,
        "audit_tier": 0,
        "audit_fields": [],
        "time_fields": [],
        "has_timetag": False,
        "has_session_state": False,
        "op_hist": {},
    }


def _audit_tier(fields: list[str]) -> int:
    """按锚点折算结构化层级。

    1 仅功能码 / 2 功能码+结果码 / 3 类型+原因+地址（四元组）/ 4 四元组+主体
    关键区分：'结果码'（异常码、错误类）≠ '原因'（104 的传送原因 COT）。
    混为一谈会把 Modbus 抬到 3 分，与规范基线矛盾。
    """
    s = set(fields)
    has_type = bool(s & {"FC", "PDU类型", "类型标识"})
    has_result = bool(s & {"异常码", "错误类/错误码"})
    has_reason = "传送原因" in s
    has_addr = bool(s & {"寄存器地址", "信息对象地址", "公共地址"})
    has_actor = bool(s & {"操作账号", "角色"})

    if not has_type:
        return 0
    if has_actor and has_reason and has_addr:
        return 4
    if has_reason and has_addr:
        return 3
    if has_result:
        return 2
    return 1


def _op_value(p: ParsedFrame) -> bool:
    return bool(p.fields.get("is_write"))


def _modbus_feats(ok: list[ParsedFrame]) -> dict:
    tids = [p.fields["tid"] for p in ok if "tid" in p.fields]
    uids = {p.fields.get("uid") for p in ok if p.fields.get("uid") is not None}
    writes = [p for p in ok if _op_value(p)]
    excs = [p for p in ok if p.fields.get("is_exception")]

    fields = ["FC", "寄存器地址"]
    if excs:
        fields.append("异常码")

    return {
        "n_write_ops": len(writes),
        # 三协议均无认证机制，故"受保护写操作"恒为 0；
        # 若现场实际部署了 TLS 隧道，写操作将不可见，A3 会回落规范基线。
        "n_guarded_ops": 0,
        "seq_present": bool(tids),
        "seq_bitwidth": 16,
        "seq_monotonic": round(_seq_monotonic(tids), 4),
        "ack_observed": False,
        "header_integrity_level": 1,  # MBAP 头无任何校验字段
        "device_scope": len(uids) >= 1 and uids != {None},
        "account_scope": False,
        "audit_fields": fields,
        "audit_tier": _audit_tier(fields),
        "time_fields": ["事务标识"] if tids else [],
        "has_timetag": False,
        "has_session_state": False,
        "op_hist": _hist(p.fields.get("fc") for p in ok),
    }


def _s7_feats(ok: list[ParsedFrame]) -> dict:
    refs = [p.fields["pdu_ref"] for p in ok if p.fields.get("pdu_ref") is not None]
    writes = [p for p in ok if _op_value(p)]
    setup = [p for p in ok if p.fields.get("is_setup")]
    errors = [p for p in ok if p.fields.get("error_class")]

    fields = ["PDU类型", "功能码"]
    if errors:
        fields.append("错误类/错误码")

    return {
        "n_write_ops": len(writes),
        "n_guarded_ops": 0,
        "seq_present": bool(refs),
        "seq_bitwidth": 16,
        "seq_monotonic": round(_seq_monotonic(refs), 4),
        "ack_observed": False,
        "header_integrity_level": 2,  # TPKT/COTP/S7 三层长度字段可交叉校验
        "device_scope": False,
        "account_scope": False,
        "audit_fields": fields,
        "audit_tier": _audit_tier(fields),
        "time_fields": ["PDU Reference", "COTP 会话"],
        "has_timetag": False,
        "has_session_state": bool(setup),
        "op_hist": _hist(p.fields.get("function") for p in ok),
    }


def _iec104_feats(ok: list[ParsedFrame]) -> dict:
    i_frames = [p for p in ok if p.fields.get("format") == "I"]
    u_frames = [p for p in ok if p.fields.get("format") == "U"]
    s_frames = [p for p in ok if p.fields.get("format") == "S"]

    ns = [p.fields["ns"] for p in i_frames if p.fields.get("ns") is not None]
    nr = [p.fields["nr"] for p in ok if p.fields.get("nr") is not None]

    cmds = [p for p in ok if p.fields.get("is_command")]
    timetag = [p for p in ok if p.fields.get("has_timetag")]

    fields = ["类型标识", "传送原因", "公共地址", "信息对象地址"]
    if timetag:
        fields.append("CP56Time2a")

    # 接收序号递增即视为"对端在确认"，这是 104 独有的抗重放证据
    ack_observed = bool(nr) and len(nr) >= 2 and max(nr) > min(nr)
    if s_frames:
        ack_observed = True

    return {
        "n_write_ops": len(cmds),
        "n_guarded_ops": 0,
        "seq_present": bool(ns),
        "seq_bitwidth": 15,
        "seq_monotonic": round(_seq_monotonic(ns), 4),
        "ack_observed": ack_observed,
        "header_integrity_level": 2,  # APCI 控制域含序号，参与端到端确认
        "device_scope": True,  # 公共地址可定位到站
        "account_scope": False,
        "audit_fields": fields,
        "audit_tier": _audit_tier(fields),
        "time_fields": ["N(S)/N(R)", "STARTDT 会话"] + (["CP56Time2a"] if timetag else []),
        "has_timetag": bool(timetag),
        "has_session_state": bool(u_frames),
        "n_i_frames": len(i_frames),
        "n_s_frames": len(s_frames),
        "op_hist": _hist(p.fields.get("type_id") for p in i_frames),
    }


def _hist(values) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        if v is None:
            continue
        out[str(v)] = out.get(str(v), 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))
