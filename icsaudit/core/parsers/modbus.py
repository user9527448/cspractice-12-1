"""Modbus/TCP 解析。

帧结构（MBAP 7 字节 + PDU）：
  Transaction ID (2) | Protocol ID (2) | Length (2) | Unit ID (1) | FC (1) | Data
"""

from __future__ import annotations

# 写操作功能码：写单线圈/写单寄存器/写多线圈/写多寄存器/掩码写/读写多寄存器
WRITE_FCS = {0x05, 0x06, 0x0F, 0x10, 0x16, 0x17}
READ_FCS = {0x01, 0x02, 0x03, 0x04, 0x14, 0x15, 0x18}

# 常见异常码（用于 L2 结构化程度判定与证据展示）
EXC_NAMES = {
    0x01: "非法功能码",
    0x02: "非法数据地址",
    0x03: "非法数据值",
    0x04: "从站设备故障",
    0x05: "确认（处理中）",
    0x06: "从站忙",
    0x08: "存储奇偶校验错",
    0x0A: "网关路径不可用",
    0x0B: "网关目标无响应",
}


def parse(b: bytes) -> dict | None:
    if len(b) < 8:
        return None
    if b[2:4] != b"\x00\x00":
        return None

    tid = int.from_bytes(b[0:2], "big")
    length = int.from_bytes(b[4:6], "big")
    uid = b[6]
    fc = b[7]
    if fc == 0:
        return None

    is_exc = bool(fc & 0x80)
    base_fc = fc & 0x7F
    exc_code = b[8] if is_exc and len(b) > 8 else None

    register = None
    value = None
    quantity = None
    if not is_exc and len(b) >= 10:
        register = int.from_bytes(b[8:10], "big")
        if len(b) >= 12:
            tail = int.from_bytes(b[10:12], "big")
            if base_fc in (0x05, 0x06):
                value = tail
            else:
                quantity = tail

    return {
        "tid": tid,
        "length": length,
        "length_ok": abs(length - (len(b) - 6)) <= 1,
        "uid": uid,
        "fc": base_fc,
        "is_exception": is_exc,
        "exc_code": exc_code,
        "exc_name": EXC_NAMES.get(exc_code) if exc_code else None,
        "is_write": base_fc in WRITE_FCS,
        "is_read": base_fc in READ_FCS,
        "register": register,
        "value": value,
        "quantity": quantity,
    }
