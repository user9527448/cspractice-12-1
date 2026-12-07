"""外部样本覆盖报告：跑了哪些协议、认出了什么、为什么有些评不了分。

对外部下载的样本逐份做 识别 → 评分，输出一张可复核的表：
  - 帧数、识别结果（含未识别）
  - 是否具备能力基线（spec_kb），没有的标"不可评"
  - 总分与覆盖率

用法：python scripts/sample_report.py
"""

from __future__ import annotations

import contextlib
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from icsaudit.core import adapters, analyze, detect, session  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
EXT = ROOT / "samples" / "external"


def scan() -> list[dict]:
    rows = []
    for path in sorted(EXT.rglob("*.pcap*")):
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                frames = adapters.load_frames(str(path))
                re_ = session.reassemble(frames)
                cls = detect.classify(re_)
        except Exception as exc:  # noqa: BLE001
            rows.append({"file": path, "error": f"{type(exc).__name__}: {exc}"})
            continue

        named: dict[str, int] = {}
        for k, v in cls.by_protocol.items():
            if v:
                named[k] = named.get(k, 0) + len(v)
        for k, v in cls.raw_protocols.items():
            if v:
                named[k] = named.get(k, 0) + len(v)

        rows.append({
            "file": path,
            "frames": len(re_),
            "named": named,
            "unknown": len(cls.unknown),
            "tls": len(cls.tls_frames),
        })
    return rows


def scored(path: Path, want: str) -> dict | None:
    """按指定协议取评分，而不是取排名第一的那个。

    混合抓包里往往同时有多个协议，取 ranking[0] 会把 A 协议的分数挂到 B 协议名下。
    """
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            cmp = analyze.analyze_paths([str(path)])
        rep = cmp.reports.get(want)
        if rep is None or not rep.frames_total:
            return None
        key, total = want, rep.total
        return {
            "key": key,
            "name": rep.display_name,
            "total": round(total, 2),
            "coverage": round(rep.coverage, 2),
            "known": rep.known_items,
        }
    except Exception:  # noqa: BLE001
        return None


def main() -> int:
    rows = scan()
    print(f"{'样本':40} {'帧数':>6} {'识别':38} {'未识别':>5}")
    print("-" * 96)
    for r in rows:
        if "error" in r:
            print(f"{r['file'].name[:40]:40}  解析失败：{r['error'][:40]}")
            continue
        named = " ".join(f"{k}:{v}" for k, v in sorted(r["named"].items(), key=lambda x: -x[1]))
        print(f"{r['file'].name[:40]:40} {r['frames']:>6} {(named or '（无可识别协议）')[:38]:38} {r['unknown']:>5}")

    # 每个已识别协议的样本，做一次评分快照
    print("\n评分快照（每协议取一份样本，用于确认链路可跑通）：")
    seen: set[str] = set()
    snaps = []
    for r in rows:
        if "error" in r:
            continue
        for proto in r["named"]:
            if proto in seen:
                continue
            s = scored(r["file"], proto)
            if s:
                seen.add(proto)
                snaps.append((proto, r["file"].name, s))
                print(f"  {proto:10} {s['name'][:28]:28} 总分 {s['total']:6.2f}  "
                      f"覆盖 {s['coverage']:.0%}  可评 {s['known']}/12")

    doc = ["# 外部样本与协议覆盖", "",
           "> 样本来源：automayt/ICS-pcap（公开 ICS/SCADA 抓包集合），"
           "由 `scripts/fetch_samples.py` 下载并校验。",
           "> 本报告由 `scripts/sample_report.py` 生成。", "",
           "## 一、识别结果", "",
           "| 样本 | 帧数 | 识别结果 | 未识别 |", "|---|---|---|---|"]
    for r in rows:
        if "error" in r:
            doc.append(f"| `{r['file'].name}` | — | 解析失败 | — |")
            continue
        named = "、".join(f"{k}:{v}" for k, v in sorted(r["named"].items(), key=lambda x: -x[1]))
        doc.append(f"| `{r['file'].name}` | {r['frames']} | {named or '无可识别协议'} | {r['unknown']} |")

    doc += ["", "## 二、评分快照", "",
            "| 协议 | 样本 | 总分 | 覆盖率 | 可评项 |", "|---|---|---|---|---|"]
    for proto, name, s in snaps:
        doc.append(f"| {proto} | `{name}` | {s['total']:.2f} | {s['coverage']:.0%} | {s['known']}/12 |")

    doc += ["", "## 三、说明：为什么有些协议认得出却评不了分", "",
            "本系统的评分依赖两样东西：**识别画像**（认得出这是什么协议）与**能力基线**"
            "（该协议在 12 项指标上各得几分，来自规范）。", "",
            "外部样本里，BACnet、EtherNet/IP、HART-IP、FINS 等协议已经能在画像层被识别，"
            "但仓库中还没有它们的 `spec_kb` 能力基线，因此大部分指标判为「不可评」，"
            "总分只由可观测的结构项（如加密占比、序号连续性）贡献，覆盖率很低。", "",
            "这不是缺陷，是刻意设计：**没有规范依据就不给分**，而不是凭印象填一个数。"
            "补齐方式与新增 DNP3 时相同——往 `data/spec_kb.yaml` 加一份能力基线，"
            "需要逐条比对协议规范原文。", "",
            "## 四、已知边界", "",
            "| 项 | 情况 |", "|---|---|",
            "| POWERLINK / EtherCAT | 走 EtherType（0x88AB / 0x88A4），没有 TCP/UDP 端口，"
            "当前按应用层载荷识别的机制看不到它们，识别为未知 |",
            "| OPC UA / MQTT | 本轮抓取的仓库中没有对应样本，未加画像（不凭猜测加规则） |",
            "| 混合抓包 | `ethernet_ip/mb.pcap` 实为 Modbus 与 S7comm 混合流量，"
            "两万帧都能各自正确识别，不是误判 |",
            ""]
    out = ROOT / "docs" / "samples-coverage.md"
    out.write_text("\n".join(doc), encoding="utf-8")
    print(f"\n已写入 {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
