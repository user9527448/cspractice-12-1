"""核心逻辑单元测试。

覆盖重点：协议解析的字段正确性、判定规则的边界、评分合成的可复现性。
不追求行覆盖数字，优先覆盖"算错了会误导结论"的地方。
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from icsaudit.core import adapters, analyze, detect, features, recommend, rubric, scoring
from icsaudit.core.parsers import iec104, modbus, s7comm

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


# ------------------------------------------------------------------ 协议解析


def test_modbus_parse_read_request():
    # tid=0x1234, proto=0, len=6, uid=1, fc=3, addr=10, qty=5
    raw = bytes.fromhex("1234 0000 0006 01 03 000A 0005")
    f = modbus.parse(raw)
    assert f is not None
    assert f["tid"] == 0x1234
    assert f["fc"] == 3
    assert f["is_read"] is True
    assert f["is_write"] is False
    assert f["register"] == 10
    assert f["quantity"] == 5
    assert f["length_ok"] is True


def test_modbus_parse_write_coil_and_exception():
    w = modbus.parse(bytes.fromhex("0001 0000 0006 01 05 0000 FF00"))
    assert w["is_write"] is True and w["value"] == 0xFF00

    exc = modbus.parse(bytes.fromhex("0002 0000 0003 01 83 02"))
    assert exc["is_exception"] is True
    assert exc["exc_code"] == 2
    assert exc["exc_name"] == "非法数据地址"


def test_modbus_rejects_nonzero_protocol_id():
    assert modbus.parse(bytes.fromhex("0001 0001 0006 01 03 0000 0001")) is None


def test_s7_parse_setup_job():
    # TPKT(4) + COTP DT(3) + S7 头(10) + 参数(8)
    param = bytes([0xF0, 0x00]) + struct.pack(">HHH", 1, 1, 480)
    s7 = bytes([0x32, 0x01, 0x00, 0x00]) + struct.pack(">HHH", 0x0102, len(param), 0)
    body = bytes([0x02, 0xF0, 0x80]) + s7 + param
    raw = bytes([0x03, 0x00]) + struct.pack(">H", len(body) + 4) + body

    f = s7comm.parse(raw)
    assert f is not None
    assert f["cotp_type"] == 0xF0
    assert f["rosctr"] == 0x01
    assert f["pdu_ref"] == 0x0102
    assert f["function"] == 0xF0
    assert f["is_setup"] is True


def test_s7_parse_ack_data_has_error_fields():
    param = bytes([0x05, 0x01, 0xFF])
    s7 = bytes([0x32, 0x03, 0x00, 0x00]) + struct.pack(">HHH", 7, len(param), 0) + bytes([0x81, 0x04])
    body = bytes([0x02, 0xF0, 0x80]) + s7 + param
    raw = bytes([0x03, 0x00]) + struct.pack(">H", len(body) + 4) + body

    f = s7comm.parse(raw)
    assert f["rosctr"] == 0x03
    assert f["error_class"] == 0x81
    assert f["error_code"] == 0x04
    assert f["is_write"] is True


def test_iec104_i_frame_little_endian_sequence():
    """N(S)/N(R) 是低字节在前，写成大端会得到错乱序号。"""
    asdu = bytes([13, 0x01, 3, 0x00]) + struct.pack(">H", 1) + (7).to_bytes(3, "big") + b"\x00" * 5
    ctrl = struct.pack("<HH", 10 << 1, 20 << 1)
    raw = bytes([0x68, len(ctrl) + len(asdu)]) + ctrl + asdu

    f = iec104.parse(raw)
    assert f["format"] == "I"
    assert f["ns"] == 10
    assert f["nr"] == 20
    assert f["type_id"] == 13
    assert f["cot"] == 3
    assert f["ca"] == 1
    assert f["ioa"] == 7


def test_iec104_s_and_u_frames():
    s = iec104.parse(bytes([0x68, 0x04, 0x01, 0x00]) + struct.pack("<H", 42 << 1))
    assert s["format"] == "S" and s["nr"] == 42

    u = iec104.parse(bytes([0x68, 0x04, 0x07, 0x00, 0x00, 0x00]))
    assert u["format"] == "U" and u["u_name"] == "STARTDT act"


def test_iec104_command_type_flagged_as_write():
    asdu = bytes([45, 0x01, 6, 0x00]) + struct.pack(">H", 1) + (5001).to_bytes(3, "big") + b"\x01"
    ctrl = struct.pack("<HH", 0, 0)
    raw = bytes([0x68, len(ctrl) + len(asdu)]) + ctrl + asdu
    f = iec104.parse(raw)
    assert f["is_command"] is True
    assert f["is_write"] is True


# ------------------------------------------------------------------ 协议识别


def test_detect_three_protocols():
    mb = bytes.fromhex("0001 0000 0006 01 03 0000 000A")
    assert detect.detect_payload(mb).protocol == "modbus"

    s7_body = bytes([0x02, 0xF0, 0x80, 0x32, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00])
    s7 = bytes([0x03, 0x00]) + struct.pack(">H", len(s7_body) + 4) + s7_body
    assert detect.detect_payload(s7).protocol == "s7comm"

    asdu = bytes([1, 0x01, 3, 0x00]) + struct.pack(">H", 1) + (5).to_bytes(3, "big")
    c104 = bytes([0x68, 4 + len(asdu)]) + struct.pack("<HH", 0, 0) + asdu
    assert detect.detect_payload(c104).protocol == "iec104"


def test_detect_ignores_port_spoofing():
    """把 Modbus 跑在 2404 端口上，仍应凭特征识别为 Modbus。"""
    mb = bytes.fromhex("0001 0000 0006 01 03 0000 000A")
    det = detect.detect_payload(mb, sport=50000, dport=2404)
    assert det.protocol == "modbus"
    assert det.confidence >= detect.ACCEPT_THRESHOLD


def test_detect_falls_back_to_port():
    det = detect.detect_payload(b"\x00" * 4, dport=502)
    assert det.protocol == "modbus"
    assert det.confidence < detect.ACCEPT_THRESHOLD


def test_tls_record_recognised():
    assert detect.is_tls(bytes([0x16, 0x03, 0x01, 0x00, 0x05, 0x01]))
    assert detect.is_tls(bytes([0x17, 0x03, 0x03, 0x00, 0x05]))
    assert not detect.is_tls(bytes([0x68, 0x04, 0x07, 0x00]))


# ---------------------------------------------------------------------- 适配器


def test_hex_adapter_plain_and_prefixed(tmp_path):
    f = tmp_path / "frames.txt"
    f.write_text(
        "# 注释行应被忽略\n"
        "0001 0000 0006 01 03 0000 000A\n"
        "1700.0,10.0.0.1,10.0.0.2,0002 0000 0006 01 06 0000 0001\n",
        encoding="utf-8",
    )
    frames = adapters.load_frames(f)
    assert len(frames) == 2
    assert frames[0].payload[:2] == b"\x00\x01"
    assert frames[1].src == "10.0.0.1"


def test_hex_adapter_single_line_compact(tmp_path):
    f = tmp_path / "one.hex"
    f.write_text("680407000000", encoding="utf-8")
    frames = adapters.load_frames(f)
    assert len(frames) == 1
    assert frames[0].payload == bytes.fromhex("680407000000")


def test_csv_adapter(tmp_path):
    f = tmp_path / "pkts.csv"
    f.write_text(
        "time,src,dst,payload\n"
        "1.0,1.1.1.1,2.2.2.2,00010000000601030000000A\n",
        encoding="utf-8",
    )
    frames = adapters.load_frames(f)
    assert len(frames) == 1
    assert frames[0].src == "1.1.1.1"


def test_adapter_rejects_empty_and_missing(tmp_path):
    empty = tmp_path / "e.pcap"
    empty.write_bytes(b"")
    with pytest.raises(adapters.AdapterError):
        adapters.load_frames(empty)
    with pytest.raises(adapters.AdapterError):
        adapters.load_frames(tmp_path / "nope.pcap")


def test_pcap_roundtrip():
    path = SAMPLES / "modbus_normal.pcap"
    if not path.exists():
        pytest.skip("样本未生成")
    frames = adapters.load_frames(path)
    assert len(frames) >= 10
    assert frames[0].transport == "tcp"
    assert frames[0].payload[:2] != b""


# ------------------------------------------------------------------- 指标与评分


def test_rubric_has_four_dims_and_twelve_items():
    from icsaudit import config

    cfg = config.rubric()
    assert cfg["meta"]["dimensions"] == 4
    assert cfg["meta"]["items"] == 12
    assert len(list(rubric.iter_items())) == 12


def test_spec_baseline_ordering():
    """三协议规范基线必须满足 104 > S7 > Modbus，这是报告的结论前提。"""
    weights = scoring.ahp_weights().weights
    fs = features._empty_feats()  # noqa: SLF001 - 测试内部常量
    reports = {
        k: scoring.build_report(k, k, fs, weights, has_sample=False, frames_total=0)
        for k in ("modbus", "s7comm", "iec104")
    }
    assert reports["iec104"].spec_total > reports["s7comm"].spec_total
    assert reports["s7comm"].spec_total > reports["modbus"].spec_total


def test_ahp_weights_normalised_and_consistent():
    r = scoring.ahp_weights()
    assert abs(sum(r.weights.values()) - 1.0) < 1e-9
    assert r.cr < 0.1
    assert r.consistent is True
    assert r.weights["A"] == max(r.weights.values())


def test_dimension_score_bounds():
    items = [
        rubric.ItemResult("A1", "A", "x", 0, None, 0, "spec", 1.0),
        rubric.ItemResult("A2", "A", "y", 4, None, 4, "spec", 1.0),
        rubric.ItemResult("A3", "A", "z", 2, None, 2, "spec", 1.0),
    ]
    assert scoring.dimension_score(items) == pytest.approx(50.0)


def test_sequence_violation_lowers_score():
    """实测序号连续性差时，I2 应低于规范基线。"""
    good = {"seq_present": True, "seq_bitwidth": 15, "ack_observed": True,
            "seq_monotonic": 1.0, "n_decoded": 100}
    bad = {**good, "seq_monotonic": 0.4}
    assert rubric.rule_sequence_strength(good, {})["score"] == 2
    assert rubric.rule_sequence_strength(bad, {})["score"] == 1


def test_rules_return_none_without_frames():
    """没有协议帧时，协议内部指标必须"不可观测"，不能判 0 分。"""
    f = features._empty_feats()  # noqa: SLF001
    for fn in (
        rubric.rule_sequence_strength,
        rubric.rule_integrity_coverage,
        rubric.rule_identity_traceability,
        rubric.rule_time_session_basis,
        rubric.rule_structural_richness,
    ):
        assert fn(f, {}) is None


def test_encrypted_ratio_can_raise_score():
    only_tls = {"n_frames": 0, "n_tls_frames": 20, "n_decoded": 0}
    only_tls["enc_ratio"] = 1.0
    assert rubric.rule_encrypted_ratio(only_tls, {})["score"] == 4
    mixed = {"n_frames": 90, "n_tls_frames": 10, "n_decoded": 90, "enc_ratio": 0.1}
    assert rubric.rule_encrypted_ratio(mixed, {})["score"] == 1


def test_analysis_ranking_on_samples():
    files = [SAMPLES / f for f in ("modbus_normal.pcap", "s7comm_normal.pcap", "iec104_normal.pcap")]
    if not all(p.exists() for p in files):
        pytest.skip("样本未生成")
    cmp = analyze.analyze_paths([str(p) for p in files])
    order = [k for k, _ in cmp.ranking]
    assert order == ["iec104", "s7comm", "modbus"]
    assert cmp.robustness["identical_rate"] == 1.0


def test_tls_variant_raises_modbus_effective_score():
    base_p, tls_p = SAMPLES / "modbus_normal.pcap", SAMPLES / "modbus_tls.pcap"
    if not (base_p.exists() and tls_p.exists()):
        pytest.skip("样本未生成")
    plain = analyze.analyze_paths([str(base_p)]).reports["modbus"]
    tls = analyze.analyze_paths([str(tls_p)]).reports["modbus"]
    assert tls.total > plain.total
    e2 = next(i for i in tls.all_items() if i.id == "E2")
    assert e2.score == 4 and e2.basis == "sample"


def test_uplift_increases_and_is_idempotent():
    path = SAMPLES / "modbus_normal.pcap"
    if not path.exists():
        pytest.skip("样本未生成")
    cmp = analyze.analyze_paths([str(path)])
    r = cmp.reports["modbus"]
    one = recommend.uplift(r, ["M-TLS-TUNNEL"], cmp.weights)
    assert one["delta"] > 0
    twice = recommend.uplift(r, ["M-TLS-TUNNEL", "M-TLS-TUNNEL"], cmp.weights)
    assert twice["after"] == one["after"]


def test_suggest_returns_only_applicable_measures():
    path = SAMPLES / "iec104_normal.pcap"
    if not path.exists():
        pytest.skip("样本未生成")
    cmp = analyze.analyze_paths([str(path)])
    s = recommend.suggest(cmp.reports["iec104"], cmp.weights)
    ids = {m["id"] for m in s["all_singles"]}
    assert "M-62351-3" in ids
    assert "M-TLS-TUNNEL" not in ids


def test_kendall_tau_bounds():
    assert scoring.kendall_tau(["a", "b", "c"], ["a", "b", "c"]) == 1.0
    assert scoring.kendall_tau(["a", "b", "c"], ["c", "b", "a"]) == -1.0


# ------------------------------------------------------------------ 单帧速判


def test_parse_single_frame():
    res = analyze.parse_single("0001 0000 0006 01 03 0000 000A")
    assert res["protocol"] == "modbus"
    assert res["fields"]["fc"] == 3
    assert res["error"] is None


def test_parse_single_rejects_garbage():
    with pytest.raises(ValueError):
        analyze.parse_single("zz zz")
