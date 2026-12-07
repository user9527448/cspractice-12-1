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


# ------------------------------------------------------------------ Web 集成


def test_web_archive_download_and_verify(tmp_path, monkeypatch):
    """报告页应能下载档案、并跳转到复现校验页。"""
    from fastapi.testclient import TestClient

    from icsaudit import api as api_mod

    monkeypatch.setattr(api_mod, "ARCHIVE_DIR", tmp_path / "archives")
    client = TestClient(api_mod.app)

    r = client.post("/analyze", data={"preset": "1"}, follow_redirects=False)
    rid = r.headers["location"].rsplit("/", 1)[-1]
    page = client.get(f"/report/{rid}")
    assert page.status_code == 200
    assert "下载档案包" in page.text

    z = client.get(f"/api/v1/reports/{rid}/archive")
    assert z.status_code == 200
    assert z.headers["content-type"] == "application/zip"

    import re

    m = re.search(r"/verify/([A-Za-z0-9\-]+)", page.text)
    assert m, "报告页应提供复现校验入口"
    v = client.get(f"/verify/{m.group(1)}")
    assert v.status_code == 200
    assert "复现一致" in v.text


def test_web_range_merged_and_runs_three_protocols():
    """靶场与 3D 已合并：/range 永久跳转，/range3d?matrix= 直接出矩阵。"""
    from fastapi.testclient import TestClient

    from icsaudit import api as api_mod

    client = TestClient(api_mod.app)
    r = client.get("/range", follow_redirects=False)
    assert r.status_code == 308
    assert r.headers["location"] == "/range3d"

    page = client.get("/range3d")
    assert page.status_code == 200
    assert "场景靶场" in page.text

    for proto in ("modbus", "iec104", "s7comm"):
        r = client.get(f"/range3d?matrix={proto}")
        assert r.status_code == 200, proto
        assert "折算指标" in r.text, proto
        assert "三协议攻击矩阵" in r.text, proto


def test_unrecognized_protocol_does_not_fabricate_ranking():
    """没有已知协议命中时，绝不能把全部画像按规范基线凑成排名。

    这是实测中发现的严重问题：上传 EtherCAT 抓包会得到 8 个协议的评分，
    而那些协议根本没被观测到。
    """
    from icsaudit.core import analyze

    sample = REAL.parent / "external" / "ethercat" / "ethercat.pcap"
    if not sample.exists():
        pytest.skip("外部样本缺失")
    cmp = analyze.analyze_paths([str(sample)])
    assert cmp.ranking == []


def test_unrecognized_sample_renders_empty_state():
    from fastapi.testclient import TestClient

    from icsaudit import api as api_mod

    sample = REAL.parent / "external" / "ethercat" / "ethercat.pcap"
    if not sample.exists():
        pytest.skip("外部样本缺失")

    client = TestClient(api_mod.app)
    with sample.open("rb") as fh:
        r = client.post("/analyze", files={"files": (sample.name, fh)},
                        follow_redirects=False)
    rid = r.headers["location"].rsplit("/", 1)[-1]
    page = client.get(f"/report/{rid}")
    assert page.status_code == 200
    assert "未识别出已知协议" in page.text
