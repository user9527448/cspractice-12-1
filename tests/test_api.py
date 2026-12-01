"""Web 层与 REST API 的端到端测试。

这些用例对应 P5 的"含端到端用例"：从 HTTP 入口进，走完整内核，检查页面与导出产物。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from icsaudit.api import _STORE, app

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


@pytest.fixture(scope="module")
def client():
    return TestClient(app)


@pytest.fixture(scope="module")
def report_id(client):
    r = client.post("/analyze", data={"preset": "1"}, follow_redirects=False)
    assert r.status_code == 303
    loc = r.headers["location"]
    rid = loc.rsplit("/", 1)[-1]
    assert re.fullmatch(r"[0-9a-f]{12}", rid)
    return rid


# ------------------------------------------------------------------------ 页面


def test_index_page(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "拖到这里" in r.text
    assert "载入内置三协议样本" in r.text
    # 双入口导航
    assert "快速评测" in r.text and "单帧速判" in r.text


def test_report_page_content(client, report_id):
    r = client.get(f"/report/{report_id}")
    assert r.status_code == 200
    for token in ("逐项对比", "IEC 60870-5-104", "S7comm", "Modbus/TCP",
                  "Kendall", "补偿措施与回算", "规范基线"):
        assert token in r.text, token
    # 雷达图是服务端渲染的 SVG 多边形
    assert "<polygon" in r.text
    assert "权重" in r.text


def test_report_has_layered_structure(client, report_id):
    """四层信息密度：结论条 → 四维 → 逐项矩阵 → 展开依据。"""
    r = client.get(f"/report/{report_id}")
    assert "排名第一" in r.text          # L0 结论条
    assert "四维能力形态" in r.text       # L1
    assert "逐项对比（12 项 × 3 协议）" in r.text  # L2
    assert "判定证据" in r.text           # L3 展开面板
    assert "评分锚点" in r.text
    assert "要拿" in r.text and "还差" in r.text


def test_report_matrix_shows_all_items(client, report_id):
    """12 项必须全部出现在矩阵里，每项三个协议一格。"""
    r = client.get(f"/report/{report_id}")
    for iid in ("A1", "A2", "A3", "E1", "E2", "E3",
                "I1", "I2", "I3", "L1", "L2", "L3"):
        assert f'<span class="cmp-id">{iid}</span>' in r.text, iid
    # 色阶类与极差列
    assert 'class="cell s' in r.text
    assert "维度极差" in r.text or "并列" in r.text


def test_report_headline_states_gap(client, report_id):
    """结论条要给出领先分值与差距集中的维度，而不只是一个总分。"""
    r = client.get(f"/report/{report_id}")
    assert "领先" in r.text
    assert "差距集中在" in r.text or "不构成区分度" in r.text


def test_report_page_has_evidence_marks(client, report_id):
    r = client.get(f"/report/{report_id}")
    assert "实测" in r.text and "规范" in r.text


def test_frame_page_and_parse(client):
    r = client.get("/frame")
    assert r.status_code == 200

    r = client.post("/frame", data={"payload": "00 01 00 00 00 06 01 03 00 00 00 0A"})
    assert r.status_code == 200
    assert "modbus" in r.text.lower()
    assert "功能码" in r.text or "fc" in r.text


def test_frame_page_handles_garbage(client):
    r = client.post("/frame", data={"payload": "zzz"})
    assert r.status_code == 200
    assert "无法解析" in r.text or "失败" in r.text


def test_frame_page_empty(client):
    r = client.post("/frame", data={"payload": ""})
    assert r.status_code == 200
    assert "请粘贴" in r.text


def test_system_page(client):
    r = client.get("/system")
    assert r.status_code == 200
    for token in ("运行环境", "AHP 权重与一致性", "指标体系全表", "已知局限"):
        assert token in r.text, token
    # 12 项都要出现
    for iid in ("A1", "A2", "A3", "E1", "E2", "E3",
                "I1", "I2", "I3", "L1", "L2", "L3"):
        assert iid in r.text, iid


# --------------------------------------------------------------------------- API


def test_api_health(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert len(body["protocols"]) == 3
    assert body["version"]


def test_api_rubric(client):
    r = client.get("/api/v1/rubric")
    assert r.status_code == 200
    body = r.json()
    items = [i for d in body["dimensions"] for i in d["items"]]
    assert len(items) == 12
    assert abs(sum(body["weights"].values()) - 1.0) < 1e-6
    assert body["ahp"]["cr"] < 0.1


def test_api_frame_parse(client):
    r = client.post("/api/v1/frame/parse", json={"hex": "68 04 07 00 00 00"})
    assert r.status_code == 200
    assert r.json()["fields"]["u_name"] == "STARTDT act"


def test_api_frame_parse_missing_field(client):
    assert client.post("/api/v1/frame/parse", json={}).status_code == 400


def test_api_frame_parse_bad_hex(client):
    assert client.post("/api/v1/frame/parse", json={"hex": "!!!"}).status_code == 422


def test_api_report_json(client, report_id):
    r = client.get(f"/api/v1/reports/{report_id}")
    assert r.status_code == 200
    body = r.json()
    assert [x["key"] for x in body["ranking"]] == ["iec104", "s7comm", "modbus"]
    assert len(body["protocols"]) == 3


def test_api_report_not_found(client):
    assert client.get("/api/v1/reports/abcdef123456").status_code == 404


@pytest.mark.parametrize("fmt,magic", [("json", b"{"), ("html", b"<!DOCTYPE"), ("xlsx", b"PK")])
def test_api_export(client, report_id, fmt, magic):
    r = client.get(f"/api/v1/reports/{report_id}/export?fmt={fmt}")
    assert r.status_code == 200
    assert r.content.startswith(magic)
    assert "attachment" in r.headers.get("content-disposition", "")


def test_api_export_bad_format(client, report_id):
    assert client.get(f"/api/v1/reports/{report_id}/export?fmt=pdf").status_code == 400


# ------------------------------------------------------------------- 上传与容错


def test_upload_pcap(client):
    p = SAMPLES / "iec104_anomaly.pcap"
    if not p.exists():
        pytest.skip("样本未生成")
    with p.open("rb") as fh:
        r = client.post(
            "/analyze",
            files=[("files", (p.name, fh, "application/octet-stream"))],
            follow_redirects=False,
        )
    assert r.status_code == 303


def test_upload_without_files(client):
    r = client.post("/analyze", data={}, follow_redirects=False)
    assert r.status_code == 400
    assert "请选择" in r.text


def test_upload_garbage_returns_friendly_error(client):
    r = client.post(
        "/analyze",
        files=[("files", ("junk.pcap", b"not a pcap at all", "application/octet-stream"))],
        follow_redirects=False,
    )
    assert r.status_code == 400
    # 不能白屏，要给出可读错误
    assert "错误" in r.text or "失败" in r.text or "解析" in r.text


def test_store_is_bounded(client):
    """结果缓存必须是有限的，否则长时间运行会吃满内存。"""
    from icsaudit import api

    assert len(_STORE) <= api.MAX_STORED
