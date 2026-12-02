"""体系可扩展性测试。

核心主张：新增一个工控协议不需要改 Python 代码，只加两份 YAML
（protocols.yaml 的识别规则 + spec_kb.yaml 的能力画像）。
DNP3 就是按这个方式加进来的，这里把它锁成回归测试。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from icsaudit.core import analyze, detect, profile
from icsaudit.core.model import Frame

REAL = Path(__file__).resolve().parent.parent / "samples" / "real"


def test_protocols_come_from_yaml():
    ids = {p.id for p in profile.load()}
    assert {"modbus", "s7comm", "iec104", "dnp3"} <= ids
    assert profile.by_id()["dnp3"].ports == [20000]
    assert profile.by_id()["dnp3"].has_parser is False


def test_dnp3_detected_by_signature():
    payload = bytes.fromhex("05640bc403000400ef7ac1c1")
    det = profile.detect(payload, dport=20000)
    assert det.protocol == "dnp3"
    assert det.confidence >= profile.threshold()


def test_dnp3_detected_on_wrong_port():
    """改端口也要认得出来——特征优先于端口。"""
    payload = bytes.fromhex("05640bc403000400ef7ac1c1")
    det = profile.detect(payload, dport=12345)
    assert det.protocol == "dnp3"


def test_unknown_protocol_gets_structural_report():
    """完全认不出的流量也要出报告，只是覆盖度低。"""
    frames = [
        Frame(no=i, ts=0.0, src="1.1.1.1", dst="2.2.2.2", sport=7777, dport=8888,
              payload=bytes([0xAA, 0xBB, 0x00, i % 256, 0xCC, 0xDD, 0xEE, 0xFF]))
        for i in range(1, 20)
    ]
    cmp = analyze.analyze_frames(frames)
    assert "unknown" in cmp.reports
    rep = cmp.reports["unknown"]
    assert rep.frames_total == 19
    # 结构层只能测出少数几项，覆盖度必须低于 1，且不能凭空给满分
    assert 0.0 < rep.coverage < 1.0
    assert rep.known_items < 12


@pytest.mark.skipif(not (REAL / "dnp3_read.pcap").exists(), reason="DNP3 样本缺失")
def test_dnp3_scored_from_spec_profile():
    cmp = analyze.analyze_paths([str(REAL / "dnp3_read.pcap")])
    rep = cmp.reports["dnp3"]
    # 该抓包里另一帧是 1 字节噪声，已被过滤；剩 1 帧完整 DNP3
    assert rep.frames_total >= 1
    assert rep.coverage == 1.0  # 有画像 → 12 项全可评
    # DNP3 的完整性来自链接层 CRC-16，应明显高于 Modbus 的 25
    integ = next(d for d in rep.dimensions if d.id == "I")
    assert integ.score is not None and integ.score > 30


def test_unknown_frames_do_not_break_known_analysis():
    """混入无法识别的流量，不应影响已识别协议的结果。"""
    frames = []
    for i in range(3):
        frames.append(
            Frame(no=i, ts=0.0, src="9.9.9.9", dst="9.9.9.8", sport=5555, dport=6666,
                  payload=bytes([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33]))
        )
    result = detect.classify(frames)
    assert len(result.unknown) == 3
    assert all(not v for v in result.by_protocol.values())
