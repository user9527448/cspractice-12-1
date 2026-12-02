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
    assert sim.read("level") == 45.0
    assert sim.read("pump1") == 1
    assert sim.alarms() == []


def test_level_falls_when_two_pumps_run(scen):
    sc, _ = scen
    sim = Sim(sc)
    sim.write("pump1", 1)
    sim.write("pump2", 1)
    before = sim.read("level")
    run_ticks(sim, 3)
    # 进水 2，两台泵排出 12，每 tick 净 -10
    assert sim.read("level") == pytest.approx(before - 30)


def test_level_rises_when_pumps_stop(scen):
    sc, _ = scen
    sim = Sim(sc)
    sim.write("pump1", 0)
    sim.write("pump2", 0)
    before = sim.read("level")
    run_ticks(sim, 2)
    assert sim.read("level") == pytest.approx(before + 4)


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
        assert cli.read_holding(0, 1) == [450]  # 45.0% × 10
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
    assert res["robustness"]["bad_function_handled"] is True
    assert res["robustness"]["out_of_range_handled"] is True


def test_baseline_is_clean():
    res = runner.run("pumpstation", "modbus")
    assert res["baseline"]["alarms"] == []
    assert res["baseline"]["readings"]["level"] == 45.0


def test_attacks_load_with_categories():
    atks = load_attacks("pumpstation")
    assert len(atks) >= 6
    assert all(a.get("category_name") for a in atks)
    assert {a["category"] for a in atks} >= {"control", "tamper", "abuse", "replay"}
