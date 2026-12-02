"""档案包与复现校验测试。

"可验证"是这套体系的核心承诺：不是让人相信结果，而是让人自己重跑一遍。
所以测试的重点是——档案能不能复现、样本被改动能不能被发现。
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from icsaudit.core import analyze, archive, evidence

ROOT = Path(__file__).resolve().parent.parent
REAL = ROOT / "samples" / "real"

pytestmark = pytest.mark.skipif(
    not (REAL / "modbus_real.pcap").exists(), reason="真实样本缺失"
)

SAMPLES = ["modbus_real.pcap", "iec104_real.pcap"]


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("arch")
    paths = [REAL / n for n in SAMPLES]
    cmp = analyze.analyze_paths([str(p) for p in paths])
    root = archive.write(cmp, paths, tmp, label="测试档案")
    return root


def test_archive_layout(built):
    for name in ("manifest.json", "evidence.jsonl", "findings.json", "scores.json"):
        assert (built / name).exists(), name
    assert (built / "samples").is_dir()


def test_manifest_has_provenance(built):
    m = json.loads((built / "manifest.json").read_text(encoding="utf-8"))
    assert m["tool_version"]
    assert m["rubric_version"]
    assert m["evidence_count"] > 0
    assert len(m["samples"]) == 2
    assert all(len(s["sha256"]) == 64 for s in m["samples"])


def test_findings_reference_evidence(built):
    findings = json.loads((built / "findings.json").read_text(encoding="utf-8"))
    assert len(findings) == 24  # 2 协议 × 12 项
    assert all(f["evidence_refs"] for f in findings)


def test_evidence_is_structured(built):
    arc = archive.load(built)
    assert len(arc["evidence"]) > 0
    for e in arc["evidence"]:
        assert e.item
        assert e.method in ("doc", "capture", "probe", "config")
        assert "score" in e.metrics
        assert e.digest()


def test_verify_matches_on_untouched_archive(built):
    res = archive.verify(built)
    assert res["ok"] is True, res.get("score_diffs")
    assert res["evidence_diff"]["identical"] is True


def test_verify_detects_truncated_sample(built, tmp_path):
    """复制一份档案、裁剪样本，复现必须失败。"""
    copy = tmp_path / "arch"
    shutil.copytree(built, copy)
    target = copy / "samples" / "iec104_real.pcap"
    data = target.read_bytes()
    target.write_bytes(data[: len(data) // 10])  # 只留 10%，确保结果一定变化

    res = archive.verify(copy)
    assert res["ok"] is False
    assert res["score_diffs"], "裁剪样本后分数应有差异"


def test_verify_without_samples_reports_reason(tmp_path):
    cmp = analyze.analyze_paths([str(REAL / "modbus_real.pcap")])
    root = archive.write(cmp, [REAL / "modbus_real.pcap"], tmp_path, keep_samples=False)
    res = archive.verify(root)
    assert res["ok"] is False
    assert "无法复现" in res["reason"]


def test_evidence_diff_detects_change():
    a = evidence.Evidence(id="E-I2-001", item="I2", method="capture", rule="seq",
                          statement="x", metrics={"score": 2})
    b = evidence.Evidence(id="E-I2-001", item="I2", method="capture", rule="seq",
                          statement="x", metrics={"score": 1})
    d = evidence.diff([a], [b])
    assert d["identical"] is False
    assert d["changed"][0]["delta"]["score"] == [2, 1]
