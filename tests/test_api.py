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
    """结论 → 关键发现 → 四维解读 → 逐项问答 → 改进建议。"""
    r = client.get(f"/report/{report_id}")
    assert "三条关键发现" in r.text
    assert "能力形态" in r.text
    assert "四个维度分别在问什么" in r.text
    assert "逐项对比（12 项）" in r.text
    assert "怎么补：补偿措施与回算" in r.text
    # 展开面板仍保留原始证据与"再进一步"提示
    assert "判定证据" in r.text
    assert "再进一步要满足" in r.text


def test_report_uses_plain_language_not_codes(client, report_id):
    """每一项必须有一句人话问题；A1/A2 这类编号不能当主标题用。"""
    import re

    r = client.get(f"/report/{report_id}")
    questions = re.findall(r'class="q-text">([^<]+)<', r.text)
    assert len(questions) == 12, questions
    # 问题里至少要出现这些关键词，说明确实在讲人话
    joined = "".join(questions)
    for kw in ("你是谁", "重放", "加密", "校验", "操作人"):
        assert kw in joined, kw
    # 每句都以问号结尾
    assert all(q.strip().endswith("？") for q in questions), questions


def test_report_shows_pips_and_answers(client, report_id):
    """评分点与一句话答案：12 项 × 3 协议 = 36 行。"""
    import re

    r = client.get(f"/report/{report_id}")
    # 注意 q-rows 容器也含 "q-row" 前缀，正则要卡住边界
    rows = re.findall(r'class="q-row(?: lead)?"', r.text)
    assert len(rows) == 36, len(rows)
    pips = re.findall(r'class="pip"', r.text)
    assert len(pips) == 36 * 4, len(pips)
    # 答案是锚点文本，不能为空
    answers = re.findall(r'class="q-ans"[^>]*>([^<]*)<', r.text)
    assert len(answers) == 36
    assert all(a.strip() for a in answers), answers[:5]


def test_report_headline_states_gap(client, report_id):
    """结论句要给出领先分值与共同短板，而不只是一个总分。"""
    r = client.get(f"/report/{report_id}")
    assert "领先" in r.text
    assert "同为 0 分" in r.text or "无法用它们区分" in r.text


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
    # 协议来自画像文件，允许扩展；这里只要求覆盖到三种必做协议
    assert {"modbus", "s7comm", "iec104"} <= set(body["protocols"])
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
    # 画像里可能注册了更多协议，这里只要求覆盖到本次用到的三种
    assert {"modbus", "s7comm", "iec104"} <= set(body["protocols"])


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
