"""报告的展现文案。

刻意与计分逻辑分离：core 只管算分，这里只管怎么把分讲成人话。
改措辞不会影响任何分数，也不会动 rubric。

"一句话答案"不在这里手写，而是从 rubric 的评分锚点里按得分取值——
得分 2 就显示 2 分的锚点描述。这样答案永远与判定一致，不会出现
"文案说没有、分数却给了 2 分"的自相矛盾。
"""

from __future__ import annotations

import re

# 每项指标对应的"判定问题"。用问句，让非专业读者知道这一项在问什么。
QUESTIONS = {
    "A1": "报文里能证明“你是谁”吗？",
    "A2": "认证能挡住重放吗？",
    "A3": "危险操作（写、遥控）都要先过认证吗？",
    "E1": "协议本身支持加密吗？",
    "E2": "实际跑的流量加密了吗？",
    "E3": "密钥和证书有人管吗？",
    "I1": "报文自带防篡改校验吗？",
    "I2": "重放或乱序能被发现吗？",
    "I3": "校验覆盖到哪一层？",
    "L1": "出了事能定位到操作人吗？",
    "L2": "操作记录能还原成“谁在何时做了什么”吗？",
    "L3": "有时间基准和会话标识吗？",
}

# 每个维度的通俗解读
DIM_INTRO = {
    "A": "能不能确认对端身份。工控攻击的主流路径就是未授权的写入与遥控。",
    "E": "业务数据会不会被旁路偷看。工控流量长期明文，这是协议逆向与中间人篡改的前提。",
    "I": "报文会不会被悄悄改掉。重点不是“有没有校验和”，而是“改了你知不知道”。",
    "L": "出了事能不能查清是谁干的。检测、取证、定责都依赖这一维。",
}

# 维度的简短名词（用于一句话定位）
DIM_NOUN = {"A": "认证", "E": "加密", "I": "完整性", "L": "可审计"}


def short_text(text: str, limit: int = 26) -> str:
    """取第一个短句，用于行内展示。完整文本仍放在展开面板里。"""
    if not text:
        return ""
    first = re.split(r"[，；。：]", text.strip(), maxsplit=1)[0]
    first = first.strip()
    if len(first) <= limit:
        return first
    return first[:limit].rstrip() + "…"


def answer_for(anchor: dict, score: int) -> tuple[str, str]:
    """按得分取锚点描述作为"一句话答案"，返回（完整, 精简）。

    若该档位没写锚点，向下找最近的一档——保证永远有话可说，
    且说的永远是"这一档"该说的话。
    """
    if not anchor:
        return "", ""
    if score is None:
        # 该项不可评（协议缺能力基线且结构推断不出）：不说"得 0 分"，直接说明原因
        return "本项不可评：该协议缺少能力基线，样本结构也不足以推断", "不可评"
    levels = []
    for k in anchor:
        try:
            levels.append(int(k))
        except (TypeError, ValueError):
            continue
    candidate = [x for x in sorted(levels) if x <= score]
    if not candidate:
        candidate = sorted(levels)
    if not candidate:
        return "", ""
    text = anchor.get(str(candidate[-1])) or ""
    return text, short_text(text)


def next_step(anchor: dict, score: int | None) -> dict | None:
    """比当前分高的最近一档，告诉读者"再进一步要满足什么"。"""
    if score is None:
        return None
    levels = []
    for k in (anchor or {}):
        try:
            levels.append(int(k))
        except (TypeError, ValueError):
            continue
    higher = sorted(x for x in levels if x > score)
    if not higher:
        return None
    lv = higher[0]
    return {"level": lv, "text": (anchor or {}).get(str(lv), "")}


def question_for(item_id: str, fallback: str) -> str:
    return QUESTIONS.get(item_id, fallback)
