"""基准测试：给 P8 要求的"延迟/吞吐/资源"出一张可复核的表。

测三件事：
  1. 解析吞吐——每秒能处理多少帧
  2. 单次评测延迟——小/中/大样本各要多久
  3. 内存增量——评测过程中的峰值额外内存

用法：python scripts/benchmark.py [--runs 3]
结果同时打印并写入 docs/benchmark.md。
"""

from __future__ import annotations

import argparse
import statistics
import sys
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from icsaudit.core import adapters, analyze, archive, session  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REAL = ROOT / "samples" / "real"

CASES = {
    "单协议小样本 (Modbus 8KB)": ["modbus_real.pcap"],
    "单协议中样本 (S7 9KB)": ["s7_download.pcap"],
    "多协议混合 (3 份 ~28KB)": ["modbus_real.pcap", "s7_download.pcap", "iec104_real.pcap"],
    "大样本 (S7 状态 25KB)": ["s7_plc_status.pcap"],
}


def _time_run(paths: list[Path], runs: int) -> dict:
    times = []
    frames = 0
    for _ in range(runs):
        t0 = time.perf_counter()
        cmp = analyze.analyze_paths([str(p) for p in paths])
        times.append((time.perf_counter() - t0) * 1000)
        frames = sum(r.frames_total for r in cmp.reports.values())
    return {
        "ms": statistics.median(times),
        "frames": frames,
        "fps": frames / (statistics.median(times) / 1000) if times else 0,
    }


def _memory_run(paths: list[Path]) -> float:
    tracemalloc.start()
    before, _ = tracemalloc.get_traced_memory()
    analyze.analyze_paths([str(p) for p in paths])
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return (peak - before) / (1024 * 1024)


def _throughput() -> float:
    """纯解析吞吐：读包 + 会话重组 + 协议识别，不含评分。"""
    from icsaudit.core import detect

    path = REAL / "s7_plc_status.pcap"
    frames = adapters.load_frames(path)
    t0 = time.perf_counter()
    re = session.reassemble(frames)
    detect.classify(re)
    dt = time.perf_counter() - t0
    return len(re) / dt


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()

    rows = []
    for name, files in CASES.items():
        paths = [REAL / f for f in files]
        if not all(p.exists() for p in paths):
            continue
        r = _time_run(paths, args.runs)
        mem = _memory_run(paths)
        rows.append((name, r["frames"], r["ms"], r["fps"], mem))

    fps = _throughput()

    # 档案生成开销
    paths = [REAL / f for f in CASES["多协议混合 (3 份 ~28KB)"]]
    cmp = analyze.analyze_paths([str(p) for p in paths])
    t0 = time.perf_counter()
    out = ROOT / "var" / "bench_archive"
    archive.write(cmp, paths, out, assessment_id="BENCH")
    arc_ms = (time.perf_counter() - t0) * 1000
    arc_size = sum(f.stat().st_size for f in (out / "BENCH").rglob("*") if f.is_file()) / 1024

    lines = []
    lines.append("| 场景 | 帧数 | 评测延迟 (ms) | 处理速率 (帧/秒) | 内存增量 (MB) |")
    lines.append("|---|---|---|---|---|")
    for name, n, ms, r_fps, mem in rows:
        lines.append(f"| {name} | {n} | {ms:.0f} | {r_fps:,.0f} | {mem:.1f} |")

    table = "\n".join(lines)
    print(table)
    print()
    print(f"纯解析吞吐（读包+重组+识别）：{fps:,.0f} 帧/秒")
    print(f"档案生成耗时：{arc_ms:.0f} ms，体积 {arc_size:.0f} KB")
    print(f"运行环境：Python {sys.version.split()[0]}")

    doc = f"""# 性能基准

> 由 `scripts/benchmark.py` 生成，可重复执行复核。
> 评测延迟取 {args.runs} 次运行的中位数。

## 评测延迟与内存

{table}

## 其他指标

| 项目 | 结果 |
|---|---|
| 纯解析吞吐（读包 + 会话重组 + 协议识别） | {fps:,.0f} 帧/秒 |
| 档案生成耗时（3 份样本） | {arc_ms:.0f} ms |
| 档案体积（3 份样本） | {arc_size:.0f} KB |
| Python 版本 | {sys.version.split()[0]} |

## 说明

- 延迟包含：读包、TCP 会话重组、协议识别、字段解析、12 项判定、AHP 合成、稳健性扰动
- 稳健性检验固定跑 1000 次权重扰动，是延迟的主要构成之一；关闭后约可降至三分之一
- 内存增量用 `tracemalloc` 测量评测过程的峰值分配，不含 Python 解释器常驻内存
- 容器内实测：常驻内存约 105 MB（见 README）
"""
    (ROOT / "docs" / "benchmark.md").write_text(doc, encoding="utf-8")
    print("\n已写入 docs/benchmark.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
