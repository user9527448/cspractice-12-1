"""S7comm 解析（TPKT + COTP + S7）。

TPKT  : 03 00 len(2)                   —— RFC1006，4 字节
COTP  : LI(1) PDUType(1) ...           —— ISO 8073
S7    : 32 ROSCTR RedID(2) PDURef(2) ParamLen(2) DataLen(2) [ErrClass ErrCode] Params
"""

from __future__ import annotations

ROSCTR = {
    0x01: "Job",
    0x02: "Ack",
    0x03: "Ack_Data",
    0x07: "Userdata",
}

COTP_TYPE = {
    0xE0: "CR 连接请求",
    0xD0: "CC 连接确认",
    0xF0: "DT 数据传输",
    0x80: "DR 断开请求",
}

# S7 用户程序功能码（Job/Ack_Data 的参数区首字节）
FUNCTION = {
    0x00: "CPU 服务",
    0x04: "读变量",
    0x05: "写变量",
    0x1A: "请求下载",
    0x1B: "下载块",
    0x1C: "下载结束",
    0x1D: "开始上传",
    0x1E: "上传",
    0x1F: "上传结束",
    0x28: "PLC 控制",
    0xF0: "建立通信",
}

# 写/控制类功能，用于认证覆盖面统计
WRITE_FUNCS = {0x05, 0x1A, 0x1B, 0x1C, 0x28}

# Userdata 区里可确认为"修改状态"的 (group, subfunc) 组合。
#
# 目前刻意为空：用真实抓包（ICS-pcap 的 s7_plc_status / s7_download）核对后发现，
# 出现频次最高的 0x11/0x44 与 0x12/0x84 分别是读时间与读 SZL（系统状态表），
# 属只读；而设置时间、写 SZL 等子功能的精确编码尚未逐条核实。
# 在核实之前一律不计入写操作——"少报"只会让认证覆盖面偏保守，
# "虚增"则会污染分母并给出错误证据。
USERDATA_WRITE: set[tuple[int, int]] = set()


def parse(b: bytes) -> dict | None:
    if len(b) < 7:
        return None
    if b[0] != 0x03 or b[1] not in (0x00, 0x01):
        return None

    tpkt_len = int.from_bytes(b[2:4], "big")
    cotp_len = b[4]
    cotp_type = b[5]

    out: dict = {
        "tpkt_len": tpkt_len,
        "tpkt_ok": tpkt_len <= len(b),
        "cotp_len": cotp_len,
        "cotp_type": cotp_type,
        "cotp_name": COTP_TYPE.get(cotp_type, f"0x{cotp_type:02X}"),
        "rosctr": None,
        "pdu_ref": None,
        "param_len": None,
        "data_len": None,
        "error_class": None,
        "error_code": None,
        "function": None,
        "function_name": None,
        "is_write": False,
        "is_setup": False,
    }

    if cotp_type != 0xF0:
        return out

    # COTP DT：F0 之后 1 字节 TPDU-NR/EOT，S7 头从偏移 7 开始
    off = 7
    if len(b) < off + 10 or b[off] != 0x32:
        return out

    rosctr = b[off + 1]
    out["rosctr"] = rosctr
    out["pdu_ref"] = int.from_bytes(b[off + 4 : off + 6], "big")
    param_len = int.from_bytes(b[off + 6 : off + 8], "big")
    data_len = int.from_bytes(b[off + 8 : off + 10], "big")
    out["param_len"] = param_len
    out["data_len"] = data_len

    hdr = 10
    if rosctr in (0x02, 0x03) and len(b) >= off + 12:
        out["error_class"] = b[off + 10]
        out["error_code"] = b[off + 11]
        hdr = 12

    p_start = off + hdr
    if rosctr in (0x01, 0x03) and len(b) > p_start:
        fn = b[p_start]
        out["function"] = fn
        out["function_name"] = FUNCTION.get(fn, f"0x{fn:02X}")
        out["is_write"] = fn in WRITE_FUNCS
        out["is_setup"] = fn == 0xF0
    elif rosctr == 0x07:
        # Userdata 参数结构：00 01 12 <len> <group> <subfunc> <seq> ...
        # group 0x11/0x12 下的子功能绝大多数是只读（读 SZL、读时间、读状态），
        # 不能一律当写操作——真实 plc_status 抓包里 142 帧 userdata 全是读取。
        out["function_name"] = "Userdata"
        if len(b) > p_start + 5 and b[p_start + 2] == 0x12:
            group = b[p_start + 4]
            subfunc = b[p_start + 5]
            out["ud_group"] = group
            out["ud_subfunc"] = subfunc
            out["function_name"] = f"Userdata {group:02X}/{subfunc:02X}"
            out["is_write"] = (group, subfunc) in USERDATA_WRITE
        # 未知子功能一律按"非写"处理：宁可少报，不可虚增写操作分母

    return out
