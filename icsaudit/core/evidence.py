"""证据对象：把"分数旁边的备注"升级为可机读、可复核的记录。

v1 的 evidence 是 list[str]，只能给人读。这带来三个后果：
  1. 无法回答"这条依据来自哪个样本、哪条规则、算出什么数"
  2. 无法被机器校验，只能靠人相信
  3. 无法重跑比对——verify 没有可验证的对象

所以证据必须结构化：每条记录自带来源、方法、规则、指标值，
使"可验证"成为可能，而不只是"可留档"。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class Evidence:
    """一条证据。

    id          稳定标识，按 item+序号生成，重跑时可对齐
    item        对应 12 项指标
    method      取证方法：doc / capture / probe / config
    rule        判定规则名（rubric.RULES 的键）
    statement   人可读的一句话结论
    metrics     支撑判断的结构化数值，verify 时逐项比对
    sample      证据来自哪个样本文件
    tool/rubric 工具与规则版本，保证档案可追溯
    """

    id: str
    item: str
    method: str
    rule: str
    statement: str
    metrics: dict[str, Any] = field(default_factory=dict)
    sample: str = ""
    tool: str = ""
    rubric: str = ""

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, sort_keys=True)

    def digest(self) -> str:
        """证据自身的指纹，用于档案完整性校验。"""
        return hashlib.sha256(self.to_json().encode("utf-8")).hexdigest()[:16]


def make_id(item: str, seq: int) -> str:
    return f"E-{item}-{seq:03d}"


def from_item_result(item_result, seq: int, method: str, rule: str,
                     sample: str = "", tool: str = "", rubric: str = "") -> Evidence:
    """把一条判定结果转成结构化证据。

    metrics 只放可复算的量（分数、置信度、证据条数），不放自然语言，
    这样 verify 才能做数值比对。
    """
    metrics = {
        "score": item_result.score,
        "spec_score": item_result.spec_score,
        "observed": item_result.observed_score,
        "confidence": round(float(item_result.confidence), 6),
        "basis": item_result.basis,
    }
    return Evidence(
        id=make_id(item_result.id, seq),
        item=item_result.id,
        method=method,
        rule=rule,
        statement="；".join(item_result.evidence)[:400],
        metrics=metrics,
        sample=sample,
        tool=tool,
        rubric=rubric,
    )


def diff(base: list[Evidence], target: list[Evidence]) -> dict:
    """两组证据的差异：按 id 对齐，比对 metrics。"""
    bmap = {e.id: e for e in base}
    tmap = {e.id: e for e in target}
    only_base = sorted(set(bmap) - set(tmap))
    only_target = sorted(set(tmap) - set(bmap))

    changed = []
    for eid in sorted(set(bmap) & set(tmap)):
        b, t = bmap[eid].metrics, tmap[eid].metrics
        keys = set(b) | set(t)
        delta = {k: [b.get(k), t.get(k)] for k in keys if b.get(k) != t.get(k)}
        if delta:
            changed.append({"id": eid, "item": bmap[eid].item, "delta": delta})

    return {
        "only_in_base": only_base,
        "only_in_target": only_target,
        "changed": changed,
        "identical": not (only_base or only_target or changed),
    }
