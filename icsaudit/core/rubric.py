"""指标判定层。

rubric.yaml 定义"指标是什么、锚点长什么样"，这里定义"怎么从特征算出分"。
规则全部是纯函数，输入特征输出 0-4 分与证据，方便单元测试。

约定：规则返回 None 表示"该样本下不可观测"，此时评分回落到规范基线。
这条约定是机考保命的关键——样本再残缺也不会崩，只会降置信度。
"""

from __future__ import annotations

import math

from .. import config
from .model import ItemResult

N0 = 30.0  # 置信度半衰参数：约 21 条证据达 0.5，90 条达 0.95


def _conf(n: int) -> float:
    if n <= 0:
        return 0.0
    return 1.0 - math.exp(-n / N0)


# --------------------------------------------------------------------------- 规则


def rule_write_op_coverage(f: dict, p: dict) -> dict | None:
    total = f.get("n_write_ops", 0)
    if total == 0:
        return None
    guarded = f.get("n_guarded_ops", 0)
    cov = guarded / total
    high = p.get("guarded_threshold_high", 0.95)
    mid = p.get("guarded_threshold_mid", 0.5)
    if cov >= high:
        score = 4
    elif cov >= mid:
        score = 2
    elif cov > 0:
        score = 1
    else:
        score = 0
    return {
        "score": score,
        "n": total,
        "evidence": [f"写/控制操作 {total} 条，其中受鉴权前置 {guarded} 条（覆盖率 {cov:.0%}）"],
        "note": "被动样本中未观察到任何鉴权前置，按 0 计" if guarded == 0 else "",
    }


def rule_encrypted_ratio(f: dict, p: dict) -> dict | None:
    total = f.get("n_frames", 0) + f.get("n_tls_frames", 0)
    if total == 0:
        return None
    ratio = f.get("enc_ratio", 0.0)
    high = p.get("high", 0.95)
    mid = p.get("mid", 0.5)
    if ratio >= high:
        score = 4
    elif ratio >= mid:
        score = 2
    elif ratio > 0.05:
        score = 1
    else:
        score = 0
    return {
        "score": score,
        "n": total,
        "evidence": [
            f"协议报文 {f.get('n_frames', 0)} 帧，TLS 记录 {f.get('n_tls_frames', 0)} 帧，"
            f"加密占比 {ratio:.1%}"
        ],
        "note": "",
    }


def rule_sequence_strength(f: dict, p: dict) -> dict | None:
    if f.get("n_decoded", 0) == 0:
        return None
    if not f.get("seq_present"):
        return {
            "score": 0,
            "n": max(f.get("n_frames", 1), 1),
            "evidence": ["报文不含任何序号或事务标识字段"],
            "note": "",
        }
    width = f.get("seq_bitwidth", 0)
    ack = f.get("ack_observed", False)
    mono = f.get("seq_monotonic", 0.0)
    streams = f.get("seq_streams", 1)
    ok = p.get("monotonic_ok", 0.98)
    inferred = bool(f.get("inferred"))

    if width >= 32 and mono >= 0.95:
        score = 3
    elif ack:
        score = 2 if mono >= ok else 1
    elif inferred and mono >= ok:
        # 无能力基线时，只能按结构强度判：流内长期严格递增，说明这个字段
        # 确实承担序号职责（而不是仅用于请求-响应配对的事务号）。
        # 注意这条只对"推断"生效——有解析器的协议，序号语义由规范与解析器确定，
        # 不能因为单调率高就上浮（Modbus 的事务号同样单调，但它只是配对用）。
        score = 2
    else:
        score = 1

    ev = [
        f"序号位宽 {width} bit，{streams} 条单向流，"
        f"流内连续性 {mono:.1%}，对端确认 {'有' if ack else '无'}"
    ]
    note = ""
    if ack and mono < ok:
        note = "样本中序号连续性异常，疑似重放或丢帧，据此下调"
    elif inferred and score == 1:
        note = ("流内连续性偏低，该字段更像请求-响应配对用的事务号，"
                "而非被强制校验的序号，故维持 1 分")
    elif inferred and score == 2:
        note = "无规范依据，按流内连续性判定；补能力基线后可据规范复核"
    return {"score": score, "n": f.get("n_decoded", 0), "evidence": ev, "note": note}


def rule_integrity_coverage(f: dict, p: dict) -> dict | None:
    if f.get("n_decoded", 0) == 0:
        return None
    lvl = f.get("header_integrity_level", 0)
    mapping = {
        0: "无任何校验，头部与载荷均裸露",
        1: "仅载荷受传输层校验和约束，协议头无校验",
        2: "头部参与长度/序号交叉校验，但无密码学保护",
        3: "头+载荷受强校验，但校验可被合法重算",
        4: "头+载荷由 MAC/签名覆盖",
    }
    return {
        "score": lvl,
        "n": max(f.get("n_decoded", 0), 1),
        "evidence": [mapping.get(lvl, "未知")],
        "note": "",
    }


def rule_identity_traceability(f: dict, p: dict) -> dict | None:
    if f.get("n_decoded", 0) == 0:
        return None
    if f.get("account_scope"):
        return {"score": 4, "n": f.get("n_decoded", 0), "evidence": ["报文含账号/角色标识"], "note": ""}
    ev = ["报文不含操作主体标识，审计只能定位到 IP"]
    if f.get("device_scope"):
        ev.append("可定位到设备（公共地址/单元标识），但设备≠主体，按锚点仍计 0")
    return {"score": 0, "n": f.get("n_decoded", 0), "evidence": ev, "note": ""}


def rule_structural_richness(f: dict, p: dict) -> dict | None:
    n = f.get("n_decoded", 0)
    if n == 0:
        return None
    # 样本太薄时不下结论：没抓到错误响应，不代表协议没有错误码。
    # "证据不足"与"证据表明缺失"必须区分开，否则会把 S7 误判到 1 分。
    if n < int(p.get("min_frames", 0)):
        return None
    tier = f.get("audit_tier", 0)
    names = {1: "仅功能码", 2: "功能码+结果码", 3: "类型+原因+地址+结果四元组", 4: "四元组+操作主体"}
    return {
        "score": tier,
        "n": n,
        "evidence": [f"可解析审计字段：{'、'.join(f.get('audit_fields') or []) or '无'}（层级：{names.get(tier, '无')}）"],
        "note": "",
    }


def rule_time_session_basis(f: dict, p: dict) -> dict | None:
    if f.get("n_decoded", 0) == 0:
        return None
    score = 0
    if f.get("seq_present"):
        score = 1
    if score and f.get("has_session_state"):
        score = 2
    if score and f.get("has_timetag"):
        score = 3
    fields = "、".join(f.get("time_fields") or []) or "无"
    return {
        "score": score,
        "n": f.get("n_decoded", 0),
        "evidence": [f"时间/会话字段：{fields}"],
        "note": "" if score else "",
    }


# 通用结构推断只能支撑"与协议语义无关"的项。
# 其余项如果拿结构推断去覆盖规范基线，会把已知协议的分压低——
# 例如 DNP3 的 CRC-16 是规范确定的，不该因为"没在结构上认出来"就扣分。
STRUCTURAL_ONLY = {"E2"}

RULES = {
    "write_op_coverage": rule_write_op_coverage,
    "encrypted_ratio": rule_encrypted_ratio,
    "sequence_strength": rule_sequence_strength,
    "integrity_coverage": rule_integrity_coverage,
    "identity_traceability": rule_identity_traceability,
    "structural_richness": rule_structural_richness,
    "time_session_basis": rule_time_session_basis,
}


# --------------------------------------------------------------------------- 打分


def iter_items():
    """按维度顺序遍历 12 项定义。"""
    for dim in config.rubric()["dimensions"]:
        for item in dim["items"]:
            yield dim, item


def spec_score(proto: str, item_id: str) -> tuple[int | None, str]:
    """规范基线。协议没有画像时返回 None——这一项就不可评，而不是判 0。"""
    kb = (config.spec_kb().get("protocols") or {}).get(proto) or {}
    entry = (kb.get("items") or {}).get(item_id)
    if not entry:
        return None, ""
    return int(entry["score"]), str(entry.get("rationale", "")).strip()


def score_items(proto: str, features: dict, has_sample: bool) -> list[ItemResult]:
    """对某协议的全部 12 项打分。"""
    results: list[ItemResult] = []

    for dim, item in iter_items():
        iid = item["id"]

        # 主动验证是最高等级证据：有实测就不猜，直接采用
        active = (features.get("active_scores") or {}).get(iid)
        if active is not None:
            results.append(
                ItemResult(
                    id=iid,
                    dimension=dim["id"],
                    name=item["name"],
                    spec_score=spec_score(proto, iid)[0],
                    observed_score=int(active),
                    score=int(active),
                    basis="active",
                    confidence=1.0,
                    evidence=(features.get("active_evidence") or {}).get(iid)
                    or ["靶场主动验证结论"],
                    rationale="",
                    anchor=item.get("anchor") or {},
                )
            )
            continue

        s_spec, rationale = spec_score(proto, iid)
        observable = bool(item.get("observable", False))
        observed: int | None = None
        evidence: list[str] = []
        n_ev = 0
        note = ""

        # 有规范基线时，只允许结构推断支撑"与语义无关"的项，避免用弱推断覆盖强结论；
        # 没有基线时，结构推断是唯一证据——此时再跳过，就等于对整类协议拒评。
        skip_inferred = (
            bool(features.get("inferred"))
            and iid not in STRUCTURAL_ONLY
            and s_spec is not None
        )

        if observable and has_sample and not skip_inferred:
            rule = RULES.get(item.get("rule", ""))
            if rule is not None:
                out = rule(features, item.get("params") or {})
                if out is not None:
                    observed = int(out["score"])
                    evidence = list(out.get("evidence") or [])
                    n_ev = int(out.get("n") or 0)
                    note = str(out.get("note") or "")
                else:
                    evidence = ["样本中未见相关操作，本项不可观测，回落规范基线"]
            else:  # pragma: no cover - YAML 配置错误时才会走到
                evidence = [f"规则 {item.get('rule')} 未实现，回落规范基线"]
        else:
            evidence = [rationale] if rationale else ["由规范判定"]

        if not has_sample:
            evidence = [rationale] if rationale else ["无样本，按规范基线"]

        if observed is not None:
            if features.get("inferred") and s_spec is None:
                score, basis, conf = observed, "inferred", min(0.6, _conf(n_ev))
                evidence = [*evidence, "结构推断：该协议尚未录入能力基线，本项由报文结构判得，建议补基线确认"]
            else:
                score, basis, conf = observed, "sample", _conf(n_ev)
        elif s_spec is not None:
            score, basis, conf = s_spec, "spec", 1.0
        else:
            score, basis, conf = None, "unknown", 0.0
            evidence = ["该协议缺少能力基线，且样本结构不足以推断本项"]

        if note:
            evidence = [*evidence, note]

        results.append(
            ItemResult(
                id=iid,
                dimension=dim["id"],
                name=item["name"],
                spec_score=s_spec,
                observed_score=observed,
                score=score,
                basis=basis,
                confidence=conf,
                evidence=evidence,
                rationale=rationale,
                anchor=item.get("anchor") or {},
            )
        )
    return results
