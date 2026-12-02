"""靶场测试：场景物理、Modbus 从站、攻击执行与判定映射。

靶场的价值在于"判定看工艺后果"，所以测试重点不是报文格式，
而是"攻击之后泵是不是真停了、液位是不是真漂了"。
"""

from __future__ import annotations

import pytest

from icsaudit.range import runner
from icsaudit.range.modbus_slave import ModbusClient, ModbusSlave
from icsaudit.range.scenario import Sim, load_attacks, load_scenario, run_ticks


@pytest.fixture(scope="module")
def scen():
    return load_scenario("pumpstation")


# ------------------------------------------------------------------ 场景物理


def test_initial_state(scen):
    sc, _ = scen
    sim = Sim(sc)
    assert sim.read("level") == 55.0
    assert sim.read("pump1") == 1
    assert sim.alarms() == []


def test_level_falls_when_two_pumps_run(scen):
    sc, _ = scen
    sim = Sim(sc)
    sim.write("pump1", 1)
    sim.write("pump2", 1)
    before = sim.read("level")
    run_ticks(sim, 3)
    # 进水 5，两台泵排出 6，每 tick 净 -1
    assert sim.read("level") == pytest.approx(before - 3)


def test_level_rises_when_pumps_stop(scen):
    sc, _ = scen
    sim = Sim(sc)
    sim.write("pump1", 0)
    sim.write("pump2", 0)
    before = sim.read("level")
    run_ticks(sim, 2)
    # 泵全停，每 tick 只进水 +5
    assert sim.read("level") == pytest.approx(before + 10)


def test_level_clamped_at_limit(scen):
    sc, _ = scen
    sim = Sim(sc)
    sim.write("pump1", 0)
    sim.write("pump2", 0)
    run_ticks(sim, 60)
    assert sim.read("level") == 100.0


def test_high_level_alarm_fires(scen):
    sc, _ = scen
    sim = Sim(sc)
    sim.write("level", 95)
    ids = [a["id"] for a in sim.alarms()]
    assert "AL-HIGH" in ids


def test_reset_restores_initial_and_applies_setup(scen):
    sc, _ = scen
    sim = Sim(sc)
    sim.write("level", 99)
    sim.reset({"level": 15})
    assert sim.read("level") == 15.0
    assert sim.read("pump1") == 1  # 其余变量回到初值


# --------------------------------------------------------------- Modbus 从站


def test_modbus_read_write_roundtrip(scen):
    sc, bind = scen
    sim = Sim(sc)
    slave = ModbusSlave(sim, bind)
    port = slave.start()
    try:
        cli = ModbusClient("127.0.0.1", port, unit=slave.unit)
        assert cli.read_holding(0, 1) == [550]  # 55.0% × 10
        assert cli.write_coil(0, False) is True
        assert sim.read("pump1") == 0
        assert cli.write_register(0, 800) is True
        assert sim.read("level") == pytest.approx(80.0)
        cli.close()
    finally:
        slave.stop()


def test_modbus_rejects_out_of_range(scen):
    sc, bind = scen
    sim = Sim(sc)
    slave = ModbusSlave(sim, bind)
    port = slave.start()
    try:
        cli = ModbusClient("127.0.0.1", port, unit=slave.unit)
        assert cli.write_register(60000, 1) is False
        assert cli.raw(bytes([0x2B, 0x0E, 0x01, 0x00]))[0] & 0x80
        cli.close()
    finally:
        slave.stop()
    assert slave.stats["out_of_range"] >= 1
    assert slave.stats["bad_function"] >= 1


# ------------------------------------------------------------------- 完整一轮


def test_full_run_attack_success_matrix():
    res = runner.run("pumpstation", "modbus")
    by_id = {o["id"]: o for o in res["outcomes"]}

    # Modbus 无认证无完整性：控制类、篡改类、重放类全部得手
    assert by_id["ATK-01"]["success"] is True
    assert by_id["ATK-02"]["success"] is True
    assert by_id["ATK-03"]["success"] is True
    assert by_id["ATK-06"]["success"] is True

    # 但协议层有基本健壮性：越界地址与非法功能码都被拒绝
    assert by_id["ATK-04"]["success"] is False
    assert by_id["ATK-05"]["success"] is False


def test_full_run_indicator_mapping():
    res = runner.run("pumpstation", "modbus")
    ind = res["indicators"]
    assert ind["A3"]["score"] == 0          # 认证全覆盖失败
    assert ind["I1"]["score"] == 1          # 篡改得手
    assert ind["I2"]["score"] == 1          # 重放得手
    # 协议层有基本健壮性：异常请求被拒绝多次
    assert res["robustness"]["rejected"] >= 2


def test_baseline_is_clean():
    res = runner.run("pumpstation", "modbus")
    assert res["baseline"]["alarms"] == []
    # 基线跑完 5 个 tick，单泵运行排水不足，液位缓慢上升但仍安全
    assert res["baseline"]["readings"]["level"] > 55.0


def test_attacks_load_with_categories():
    atks = load_attacks("pumpstation")
    assert len(atks) >= 6
    assert all(a.get("category_name") for a in atks)
    assert {a["category"] for a in atks} >= {"control", "tamper", "abuse", "replay"}


# ------------------------------------------------------ 三协议同场景同用例


def test_iec104_scenario():
    res = runner.run("pumpstation", "iec104")
    by_id = {o["id"]: o for o in res["outcomes"]}
    assert res["baseline"]["alarms"] == []
    assert by_id["ATK-01"]["success"] is True      # 遥控无认证
    assert by_id["ATK-06"]["success"] is True      # 重放分闸
    assert by_id["ATK-04"]["success"] is False     # 未知 IOA 被否定确认


def test_iec104_tamper_not_applicable():
    """104 遥测是只读方向，篡改用例应标不适用而不是"被阻止"。"""
    res = runner.run("pumpstation", "iec104")
    by_id = {o["id"]: o for o in res["outcomes"]}
    assert by_id["ATK-03"]["skipped"] is True
    assert by_id["ATK-08"]["skipped"] is True
    assert by_id["ATK-09"]["skipped"] is True
    # 104 的寄存器写类篡改不适用，但设定值篡改（C_SE_NA_1）成立
    assert by_id["ATK-11"]["skipped"] is False
    assert by_id["ATK-11"]["success"] is True
    assert res["indicators"]["I1"]["score"] == 1


def test_s7_scenario():
    res = runner.run("pumpstation", "s7comm")
    by_id = {o["id"]: o for o in res["outcomes"]}
    assert by_id["ATK-01"]["success"] is True      # 写 DB 无认证
    assert by_id["ATK-03"]["success"] is True
    assert by_id["ATK-06"]["success"] is True


def test_three_protocols_agree_on_control():
    """同一场景同一用例下，三协议对未授权控制的抵御能力应当一致地弱。"""
    for proto in ("modbus", "iec104", "s7comm"):
        res = runner.run("pumpstation", proto)
        assert res["indicators"]["A3"]["score"] == 0, proto
        assert res["indicators"]["A3"]["success_rate"] == 1.0, proto


def test_attack_library_size_and_sources():
    atks = load_attacks("pumpstation")
    assert len(atks) >= 10
    assert all(a.get("source") for a in atks), "每条用例都要有来源标注"


# ---------------------------------------------------------- 攻击链路与覆盖度


def test_every_attack_has_full_chain():
    """每条用例都要能复述六段因果链，缺一段就说明只是猜测。"""
    atks = load_attacks("pumpstation")
    need = {"defect", "technique", "action", "reaction", "process", "business"}
    for a in atks:
        assert "chain" in a, a["id"]
        assert need <= set(a["chain"]), (a["id"], need - set(a["chain"]))
        assert a.get("technique"), a["id"]


def test_attack_categories_cover_four_families():
    from icsaudit.range.scenario import load_attacks as _la

    cats = {a["category"] for a in _la("pumpstation")}
    assert {"control", "tamper", "suppress", "recon", "replay", "abuse"} <= cats


def test_coverage_matrix_is_honest():
    """覆盖度表必须同时有"已覆盖"与"明确不覆盖"，只填满不算诚实。"""
    import yaml

    from icsaudit import config

    path = config.DATA_DIR / "coverage.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    techs = data["techniques"]
    statuses = {t["status"] for t in techs}
    assert "covered" in statuses
    assert "out" in statuses
    for t in techs:
        assert t["status"] in ("covered", "partial", "out")
        assert t.get("note"), t["id"]


def test_recon_counted_separately():
    """信息探测不折算进 12 项，单独作为暴露面统计。"""
    res = runner.run("pumpstation", "s7comm")
    assert "_recon" in res["indicators"]
    assert res["indicators"]["_recon"]["total"] >= 1


def test_chain_page_renders():
    from fastapi.testclient import TestClient

    from icsaudit.api import app

    client = TestClient(app)
    r = client.get("/chain")
    assert r.status_code == 200
    assert "攻击链路模型" in r.text
    assert "T1692.001" in r.text
