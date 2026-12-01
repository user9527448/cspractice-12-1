"""真实抓包回归测试。

这些用例锁定的是"用真实流量回测才发现的两个 bug"，防止以后改回去：
  1. 序号连续性必须按单向流计算，全局混算会把 104 的 I2 从 2 分打成 1 分
  2. S7 的 userdata 不能一律当写操作，否则只读查询会污染认证覆盖率的分母
"""

from __future__ import annotations

from pathlib import Path

import pytest

from icsaudit.core import adapters, analyze, detect, features

REAL = Path(__file__).resolve().parent.parent / "samples" / "real"

pytestmark = pytest.mark.skipif(
    not REAL.exists(), reason="真实样本未就绪（见 samples/real/README.md）"
)


def _feats(name: str, proto: str) -> dict:
    frames = adapters.load_frames(REAL / name)
    return features.build(proto, detect.classify(frames))


def test_real_files_present():
    files = sorted(p.name for p in REAL.glob("*.pcap"))
    assert len(files) >= 7, files


def test_iec104_sequence_uses_per_stream():
    """回归：全局混算会把流内连续性算成 60% 左右，正确结果应接近 100%。"""
    f = _feats("iec104_real.pcap", "iec104")
    assert f["n_decoded"] > 50
    assert f["seq_streams"] >= 2, "应识别出多条单向流"
    assert f["seq_monotonic"] >= 0.95, f"流内连续性偏低：{f['seq_monotonic']}"
    assert f["ack_observed"] is True


def test_iec104_real_scores_full_integrity():
    """真实抓包不应把 104 的完整性分压低到规范基线以下。"""
    cmp = analyze.analyze_paths([str(REAL / "iec104_real.pcap")])
    i2 = next(i for i in cmp.reports["iec104"].all_items() if i.id == "I2")
    assert i2.score == 2
    assert i2.basis == "sample"


def test_s7_userdata_not_counted_as_write():
    """回归：plc_status 里的 142 帧 userdata 是读 SZL/读时间，不是写。"""
    f = _feats("s7_plc_status.pcap", "s7comm")
    assert f["n_decoded"] > 150
    assert f["n_write_ops"] == 0, f"误判写操作 {f['n_write_ops']} 条"


def test_s7_download_detects_writes():
    f = _feats("s7_download.pcap", "s7comm")
    assert f["n_write_ops"] > 0, "下载块应被识别为写操作"


def test_s7_read_has_no_writes():
    f = _feats("s7_read.pcap", "s7comm")
    assert f["n_write_ops"] == 0


def test_real_ranking_matches_synthetic():
    """真实样本与合成样本应给出一致的排名——这是外部效度的最低要求。"""
    files = [
        REAL / "modbus_real.pcap",
        REAL / "s7_download.pcap",
        REAL / "iec104_real.pcap",
    ]
    cmp = analyze.analyze_paths([str(p) for p in files])
    assert [k for k, _ in cmp.ranking] == ["iec104", "s7comm", "modbus"]


def test_real_modbus_decodes_fully():
    f = _feats("modbus_real.pcap", "modbus")
    assert f["n_decoded"] == f["n_frames"], "该样本应 100% 解析"
