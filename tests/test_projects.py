"""项目持久化与基线对比的测试。

这一层最容易出"看起来能用、实际数据错"的问题（编号重复、diff 错位、
规则版本混淆），所以既测数据又测页面。
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from icsaudit import db
from icsaudit.api import app
from icsaudit.core import analyze

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


@pytest.fixture()
def tmpdb(tmp_path, monkeypatch):
    monkeypatch.setenv("ICSAUDIT_DB", str(tmp_path / "test.db"))
    db.init()
    return tmp_path / "test.db"


@pytest.fixture()
def client():
    return TestClient(app)


def _cmp(name: str):
    return analyze.analyze_paths([str(SAMPLES / name)])


# --------------------------------------------------------------------- 项目 CRUD


def test_create_and_get_project(tmpdb):
    pid = db.create_project("XX变电站-Q4", "站控层")
    assert pid
    p = db.get_project(pid)
    assert p["name"] == "XX变电站-Q4"
    assert p["note"] == "站控层"
    assert p["count"] == 0
    assert db.get_project("nope") is None


def test_list_projects_includes_counts(tmpdb):
    pid = db.create_project("A")
    db.add_assessment(pid, _cmp("modbus_normal.pcap"), ["m.pcap"])
    rows = db.list_projects()
    assert len(rows) == 1
    assert rows[0]["count"] == 1
    assert rows[0]["last_winner"]


def test_assessment_number_is_unique_and_sequential(tmpdb):
    pid = db.create_project("A")
    a1 = db.add_assessment(pid, _cmp("modbus_normal.pcap"), ["1.pcap"])
    a2 = db.add_assessment(pid, _cmp("modbus_normal.pcap"), ["2.pcap"])
    assert a1["number"] != a2["number"]
    assert a1["number"].endswith("-01")
    assert a2["number"].endswith("-02")


def test_temp_assessment_has_tmp_number(tmpdb):
    rec = db.add_assessment(None, _cmp("modbus_normal.pcap"), ["x.pcap"])
    assert "TMP" in rec["number"]
    assert db.list_assessments(None)[0]["id"] == rec["id"]


# ------------------------------------------------------------------------ 基线对比


def test_compare_detects_upgrade(tmpdb):
    """明文 Modbus → 部署 TLS：E2 应从 0 升到 4。"""
    pid = db.create_project("产线")
    base = db.add_assessment(pid, _cmp("modbus_normal.pcap"), ["before.pcap"])
    target = db.add_assessment(pid, _cmp("modbus_tls.pcap"), ["after.pcap"])

    d = db.compare(base["id"], target["id"])
    assert d is not None
    modbus = next(p for p in d["protocols"] if p["key"] == "modbus")
    assert modbus["total_delta"] > 0

    e2 = next(i for i in modbus["items"] if i["id"] == "E2")
    assert e2["before"] == 0
    assert e2["after"] == 4
    assert e2["delta"] == 4
    assert d["changed_items"] >= 1


def test_compare_same_rubric_flag(tmpdb):
    pid = db.create_project("A")
    a = db.add_assessment(pid, _cmp("modbus_normal.pcap"), ["a.pcap"])
    b = db.add_assessment(pid, _cmp("modbus_normal.pcap"), ["b.pcap"])
    d = db.compare(a["id"], b["id"])
    assert d["rubric_same"] is True
    assert d["changed_items"] == 0


def test_compare_missing_returns_none(tmpdb):
    assert db.compare("nope", "nope") is None


def test_assessment_payload_roundtrip(tmpdb):
    rec = db.add_assessment(None, _cmp("iec104_normal.pcap"), ["i.pcap"])
    got = db.get_assessment(rec["id"])
    assert got["payload"]["ranking"]
    assert got["scores"]["protocols"]["iec104"]["total"] > 0


# ------------------------------------------------------------------------- 页面


def test_projects_page_and_create(tmpdb, client):
    r = client.get("/projects")
    assert r.status_code == 200
    assert "新建项目" in r.text

    r = client.post("/projects", data={"name": "测试站", "note": ""}, follow_redirects=False)
    assert r.status_code == 303
    loc = r.headers["location"]
    assert loc.startswith("/projects/")

    r = client.get(loc)
    assert r.status_code == 200
    assert "测试站" in r.text
    assert "测评历史" in r.text


def test_project_not_found(tmpdb, client):
    assert client.get("/projects/deadbeef").status_code == 404


def test_compare_page_renders(tmpdb, client):
    pid = db.create_project("站")
    a = db.add_assessment(pid, _cmp("modbus_normal.pcap"), ["a.pcap"])
    b = db.add_assessment(pid, _cmp("modbus_tls.pcap"), ["b.pcap"])

    r = client.get(f"/compare?base={a['id']}&target={b['id']}")
    assert r.status_code == 200
    assert "基线对比" in r.text
    assert "逐项变化" in r.text


def test_compare_page_requires_params(tmpdb, client):
    r = client.get("/compare", follow_redirects=False)
    assert r.status_code == 303


def test_report_shows_number_and_project(tmpdb, client):
    r = client.post(
        "/analyze",
        data={"preset": "1", "project_name": "演示项目"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    page = client.get(r.headers["location"])
    assert page.status_code == 200
    assert "报告编号" in page.text
    assert "演示项目" in page.text
    assert "评分规则" in page.text


def test_report_has_selection_section(client):
    r = client.post("/analyze", data={"preset": "1"}, follow_redirects=False)
    page = client.get(r.headers["location"])
    assert "协议选型建议" in page.text
    assert "补偿上限" in page.text
