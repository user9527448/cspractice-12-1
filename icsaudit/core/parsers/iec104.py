"""IEC 60870-5-104 解析（APCI + ASDU）。

APCI : 68 len(1) Ctrl(4)
       I 格式：bit0=0，含 15 位 N(S)、N(R)
       S 格式：0x01，仅 N(R)
       U 格式：0x03 起，STARTDT/STOPDT/TESTFR
ASDU : TypeID(1) VSQ(1) COT(1) OA(1) CA(2) IOA(3) ...
"""

from __future__ import annotations

U_TYPES = {
    0x07: "STARTDT act",
    0x0B: "STARTDT con",
    0x13: "STOPDT act",
    0x23: "STOPDT con",
    0x43: "TESTFR act",
    0x83: "TESTFR con",
}

# 控制方向 ASDU（遥控/设定值/对时等），用于认证覆盖面统计
COMMAND_TYPES = {
    45: "C_SC_NA_1 单点遥控",
    46: "C_DC_NA_1 双点遥控",
    47: "C_RC_NA_1 步调节",
    48: "C_SE_NA_1 归一化设定值",
    49: "C_SE_NB_1 标度化设定值",
    50: "C_SE_NC_1 短浮点设定值",
    51: "C_BO_NA_1 位串",
}

MONITOR_TYPES = {
    1: "M_SP_NA_1 单点信息",
    3: "M_DP_NA_1 双点信息",
    9: "M_ME_NA_1 归一化测量值",
    11: "M_ME_NB_1 标度化测量值",
    13: "M_ME_NC_1 短浮点测量值",
    30: "M_SP_TB_1 带时标单点",
    31: "M_DP_TB_1 带时标双点",
    34: "M_ME_TD_1 带时标归一化",
    36: "M_ME_TF_1 带时标短浮点",
}

# 带 CP56Time2a 时标的类型标识（L3 判定用）
TIMETAG_TYPES = {30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 58, 59, 60, 61, 62, 63, 64}

# 传送原因 COT
COT_NAMES = {
    1: "周期",
    2: "背景扫描",
    3: "突发",
    5: "被请求",
    6: "激活",
    7: "激活确认",
    8: "停止激活",
    9: "停止激活确认",
    10: "激活终止",
    20: "响应站召唤",
    44: "未知类型标识",
    45: "未知传送原因",
    46: "未知公共地址",
    47: "未知信息对象地址",
}


def parse(b: bytes) -> dict | None:
    if len(b) < 6 or b[0] != 0x68:
        return None

    apdu_len = b[1]
    c0, c1, c2, c3 = b[2], b[3], b[4], b[5]

    out: dict = {
        "apdu_len": apdu_len,
        "len_ok": apdu_len == len(b) - 2,
        "format": None,
        "ns": None,
        "nr": None,
        "u_type": None,
        "u_name": None,
        "type_id": None,
        "type_name": None,
        "cot": None,
        "cot_name": None,
        "cot_negative": False,
        "ca": None,
        "ioa": None,
        "has_timetag": False,
        "is_write": False,
        "is_command": False,
    }

    # 控制域 4 个八位组，序号按"低字节在前"放置：
    #   N(S) = (octet2 << 8 | octet1) >> 1，N(R) 同理。
    # 这一点极易写错（写成大端会得到完全错乱的序号），已记入纠错报告。
    if c0 & 0x01 == 0x00:
        out["format"] = "I"
        out["ns"] = ((c1 << 8) | c0) >> 1
        out["nr"] = ((c3 << 8) | c2) >> 1
    elif c0 == 0x01:
        out["format"] = "S"
        out["nr"] = ((c3 << 8) | c2) >> 1
        return out
    elif c0 & 0x03 == 0x03:
        out["format"] = "U"
        out["u_type"] = c0
        out["u_name"] = U_TYPES.get(c0, f"U 0x{c0:02X}")
        return out
    else:
        return None

    asdu = b[6 : 2 + apdu_len]
    if len(asdu) < 6:
        return out

    type_id = asdu[0]
    cot = asdu[2]
    ca = int.from_bytes(asdu[4:6], "big") if len(asdu) >= 6 else None

    out["type_id"] = type_id
    out["type_name"] = COMMAND_TYPES.get(type_id) or MONITOR_TYPES.get(type_id) or f"类型 {type_id}"
    out["cot"] = cot & 0x3F
    out["cot_name"] = COT_NAMES.get(cot & 0x3F)
    out["cot_negative"] = bool(cot & 0x40)
    out["ca"] = ca
    if len(asdu) >= 9:
        out["ioa"] = int.from_bytes(asdu[6:9], "big")
    out["has_timetag"] = type_id in TIMETAG_TYPES
    out["is_command"] = type_id in COMMAND_TYPES
    out["is_write"] = out["is_command"]
    return out
