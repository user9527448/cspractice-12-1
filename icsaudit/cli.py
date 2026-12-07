"""命令行入口。

CLI 与 Web 共用同一内核——这是 P3 的"可调用接口"要求，也是 Docker 起不来时的保命通道。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, config
from .core import adapters, analyze, archive, probe, scoring, session
from .core.model import Comparison
from .range import runner as range_runner


def _fmt_table(rows: list[list[str]], header: list[str]) -> str:
    widths = [len(h) for h in header]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(str(c)))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(header))
    sep = "  ".join("-" * widths[i] for i in range(len(header)))
    body = "\n".join(
        "  ".join(str(c).ljust(widths[i]) for i, c in enumerate(r)) for r in rows
    )
    return f"{line}\n{sep}\n{body}"


def _render(cmp: Comparison) -> str:
    out: list[str] = []
    out.append(f"工控协议安全性测评报告  v{__version__}")
    out.append(f"生成时间：{cmp.generated_at}")
    if cmp.sample_files:
        out.append(f"样本：{', '.join(cmp.sample_files)}")
    out.append("")

    w = cmp.weights
    out.append(f"权重（AHP，CR={cmp.ahp_meta['cr']:.4f}，"
               f"{'通过' if cmp.ahp_meta['consistent'] else '未通过'}一致性检验）："
               f"认证 {w['A']:.3f} / 加密 {w['E']:.3f} / "
               f"完整性 {w['I']:.3f} / 可审计 {w['L']:.3f}")
    out.append("")

    rows = []
    for rank, (key, total) in enumerate(cmp.ranking, 1):
        r = cmp.reports[key]
        d = {x.id: x.score for x in r.dimensions}
        rows.append([
            str(rank), r.display_name,
            f"{d['A']:.1f}", f"{d['E']:.1f}", f"{d['I']:.1f}", f"{d['L']:.1f}",
            f"{total:.2f}", f"{r.confidence:.2f}", f"{r.coverage:.0%}", f"{r.frames_total}",
        ])
    out.append(_fmt_table(rows, ["#", "协议", "认证", "加密", "完整性", "可审计", "总分", "置信度", "覆盖度", "样本帧"]))
    out.append("")

    rb = cmp.robustness
    out.append(f"排名稳健性：权重±{rb['perturb_pct']:.0%} 扰动 {rb['runs']} 次，"
               f"排名不变率 {rb['identical_rate']:.1%}，平均 Kendall τ = {rb['mean_kendall_tau']:.3f}")
    out.append(f"纯规范基线排名：{' > '.join(cmp.reports[k].display_name for k, _ in cmp.spec_ranking)}")
    out.append("")

    for key, _ in cmp.ranking:
        r = cmp.reports[key]
        out.append(f"── {r.display_name}（{r.total:.2f} 分，规范基线 {r.spec_total:.2f}）")
        detail = []
        for dim in r.dimensions:
            for item in dim.items:
                mark = "实测" if item.basis == "sample" else "规范"
                detail.append([
                    item.id, item.name,
                    "N/A" if item.score is None else str(item.score),
                    "—" if item.spec_score is None else str(item.spec_score),
                    mark, f"{item.confidence:.2f}", item.evidence[0][:46] if item.evidence else "",
                ])
        out.append(_fmt_table(detail, ["项", "指标", "得分", "规范", "依据", "置信", "证据摘要"]))
        out.append("")
    return "\n".join(out)


def cmd_analyze(args) -> int:
    try:
        cmp = analyze.analyze_paths(args.paths)
    except Exception as exc:  # noqa: BLE001
        print(f"[错误] {exc}", file=sys.stderr)
        return 2

    text = _render(cmp)
    print(text)

    if args.out:
        outdir = Path(args.out)
        outdir.mkdir(parents=True, exist_ok=True)
        (outdir / "report.json").write_text(
            json.dumps(cmp.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (outdir / "report.txt").write_text(text, encoding="utf-8")
        print(f"\n已写入：{outdir / 'report.json'}、{outdir / 'report.txt'}")
    if args.json:
        print(json.dumps(cmp.to_dict(), ensure_ascii=False, indent=2))
    return 0


def cmd_frame(args) -> int:
    hexstr = " ".join(args.hex)
    try:
        res = analyze.parse_single(hexstr)
    except Exception as exc:  # noqa: BLE001
        print(f"[错误] {exc}", file=sys.stderr)
        return 2
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_probe(args) -> int:
    """通用探针：把抓包里的会话重放到目标上，看它认不认。"""
    try:
        frames = session.reassemble(adapters.load_many([args.pcap]))
    except Exception as exc:  # noqa: BLE001
        print(f"[错误] 读取样本失败：{exc}", file=sys.stderr)
        return 2

    pdus = probe.client_pdus(frames)
    print(f"样本：{args.pcap}  重组后客户端 PDU：{len(pdus)} 个")

    if args.dry_run:
        for i, body in enumerate(pdus[: args.max_pdus], 1):
            print(f"  [{i:02d}] {len(body):3}B  {body[:16].hex(' ')}")
        print("（--dry-run：未发起连接）")
        return 0

    host, _, port = args.target.partition(":")
    if not host or not port.isdigit():
        print("[错误] --target 应为 host:port，例如 127.0.0.1:5020", file=sys.stderr)
        return 2

    target = probe.Target(host=host, port=int(port),
                          timeout=args.timeout, max_pdus=args.max_pdus)
    res = probe.run(frames, target)

    if res.get("error"):
        print(f"[错误] {res['error']}", file=sys.stderr)
        return 2

    print(f"目标：{res['target']}")
    for name, r in res["probes"].items():
        print(f"  {name:<9} 发送 {r.sent:>3}  应答 {r.responded:>3}  "
              f"断开 {r.closed:>3}  静默 {r.silent:>3}  → {r.verdict}")
    print()
    for k, v in res["verdict"].items():
        print(f"  {k}: {v}")
    if res["active_scores"]:
        print()
        for iid, sc in res["active_scores"].items():
            print(f"  {iid} 判为 {sc} 分（主动验证）")
    else:
        print("  未得出可回写评分的结论")

    if args.json:
        import json as _json

        print(_json.dumps(
            {k: v for k, v in res.items() if k != "probes"}, ensure_ascii=False, indent=2))
    return 0


def cmd_profile(args) -> int:
    """无基线协议：先从样本生成一份可填的能力基线脚手架。

    产品含义：任何协议都能进入测评流程。工具先把"从报文里能判出来的"给你，
    剩下的 12 项按模板填分即可，不需要改代码，也不需要等工具升级。
    """
    import yaml as _yaml

    from .core import analyze as _analyze

    try:
        cmp = _analyze.analyze_paths([args.pcap])
    except Exception as exc:  # noqa: BLE001
        print(f"[错误] 读取样本失败：{exc}", file=sys.stderr)
        return 2
    if not cmp.ranking:
        print("[错误] 样本里没有可识别的协议", file=sys.stderr)
        return 2

    key, total = cmp.ranking[0]
    rep = cmp.reports[key]
    pid = args.id or key
    name = args.name or rep.display_name

    observed, missing = {}, []
    for item in rep.all_items():
        if item.score is not None:
            observed[item.id] = item.score
        else:
            missing.append(item.id)

    doc = {
        pid: {
            "name": name,
            "source": "待填：规范名称与版本（如 GB/T xxxx / IEC xxxxx）",
            "note": f"由 {args.pcap} 自动生成脚手架；observed 为结构推断结果，仅作填写参考",
            "items": {
                iid: {
                    "score": None,
                    "rationale": "待补：依据规范说明本项判据",
                    "verify": True,
                }
                for iid in missing
            },
            "observed": observed,
        }
    }
    text = _yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)
    if args.write:
        out = __import__("pathlib").Path(args.write)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"已写入 {out}")
        print(f"  已推断 {len(observed)} 项：{', '.join(observed)}")
        print(f"  待补 {len(missing)} 项：{', '.join(missing)}")
        print("填完后把 items 合并进 data/spec_kb.yaml，重新评测即可满覆盖。")
    else:
        print(text)
    return 0


def cmd_assess(args) -> int:
    """完整测评：出分数 + 出档案包（可复核、可留档）。"""
    from pathlib import Path as _P

    try:
        cmp = analyze.analyze_paths(args.paths)
        root = archive.write(
            cmp,
            [_P(p) for p in args.paths],
            _P(args.out),
            keep_samples=not args.no_samples,
            label=args.label,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"[错误] {exc}", file=sys.stderr)
        return 2

    print(f"测评完成：{len(args.paths)} 份样本，{len(cmp.ranking)} 个协议")
    for rank, (k, total) in enumerate(cmp.ranking, 1):
        r = cmp.reports[k]
        print(f"  {rank}. {r.display_name:<30} {total:6.2f}  覆盖 {r.coverage:.0%}  置信 {r.confidence:.2f}")
    print("")
    print(f"档案：{root}")
    print(f"复现校验： python -m icsaudit.cli verify {root}")
    return 0


def cmd_verify(args) -> int:
    """复现校验：拿档案里的样本重跑，比对分数与证据。"""
    from pathlib import Path as _P

    try:
        res = archive.verify(_P(args.archive))
    except Exception as exc:  # noqa: BLE001
        print(f"[错误] {exc}", file=sys.stderr)
        return 2

    print(f"档案：{res.get('assessment')}  工具 {res.get('tool_version')}  规则 v{res.get('rubric_version')}")
    print(f"样本：{', '.join(res.get('samples') or []) or '（未保存）'}")
    print()
    if res.get("reason"):
        print(f"[无法复现] {res['reason']}")
        return 1
    if res["ok"]:
        print("复现结果：一致（分数与证据全部吻合）")
        return 0

    print("复现结果：存在差异")
    for d in res.get("score_diffs", []):
        print(f"  分数差异 {d}")
    ed = res.get("evidence_diff", {})
    if ed.get("only_in_base"):
        print(f"  仅档案中存在的证据：{len(ed['only_in_base'])} 条")
    if ed.get("only_in_target"):
        print(f"  仅本次重算存在的证据：{len(ed['only_in_target'])} 条")
    if ed.get("changed"):
        print(f"  数值变化的证据：{len(ed['changed'])} 条")
        for c in ed["changed"][:5]:
            print(f"    {c['id']}({c['item']}) {c['delta']}")
    return 1


def _range_matrix(args) -> int:
    """三协议 × 全部用例的成功矩阵——报告第 6 章的主表。"""
    protos = ["modbus", "iec104", "s7comm"]
    results = {}
    for proto in protos:
        try:
            results[proto] = range_runner.run(args.scenario, proto, ticks=args.ticks)
        except Exception as exc:  # noqa: BLE001
            print(f"[错误] {proto} 执行失败：{exc}", file=sys.stderr)
            return 2

    first = results[protos[0]]
    print(f"场景：{first['scenario']['name']}（{first['scenario']['id']}）")
    print(f"基线：{first['baseline']['level']}%，告警 {len(first['baseline']['alarms'])} 条")
    print()

    names = {"modbus": "Modbus", "iec104": "IEC 104", "s7comm": "S7comm"}
    rows = []
    for idx, atk in enumerate(first["outcomes"]):
        aid, name, cat = atk["id"], atk["name"], atk["category_name"]
        cells = []
        for proto in protos:
            o = results[proto]["outcomes"][idx]
            if o.get("skipped"):
                cells.append("—")
            else:
                cells.append("得手" if o["success"] else "被拒")
        rows.append([aid, name, cat, *cells])
    print(_fmt_table(rows, ["编号", "攻击用例", "类别", *[names[p] for p in protos]]))
    print()
    print("（— 表示该协议语义下不适用，不计入成功率的分子分母）")
    print()

    ind_rows = []
    for iid in ("A3", "I1", "I2"):
        cells = []
        for proto in protos:
            info = results[proto]["indicators"].get(iid)
            cells.append(f"{info['score']}" if info else "—")
        ind_rows.append([iid, *cells])
    print(_fmt_table(ind_rows, ["指标", *[names[p] for p in protos]]))

    if args.json:
        import json as _json

        print(_json.dumps(results, ensure_ascii=False, indent=2))
    return 0


def cmd_range(args) -> int:
    """在工业场景靶场上跑攻击用例，按工艺后果判定协议能力。"""
    if getattr(args, "matrix", False):
        return _range_matrix(args)

    try:
        res = range_runner.run(args.scenario, args.protocol, ticks=args.ticks)
    except Exception as exc:  # noqa: BLE001
        print(f"[错误] {exc}", file=sys.stderr)
        return 2

    print(f"场景：{res['scenario']['name']}（{res['scenario']['id']}）")
    print(f"基线：正常流程 {len(res['baseline']['operations'])} 步，"
          f"液位 {res['baseline']['level']}%，告警 {len(res['baseline']['alarms'])} 条")
    print()
    rows = []
    for o in res["outcomes"]:
        status = "不适用" if o.get("skipped") else ("攻击成功" if o["success"] else "被阻止")
        rows.append([o["id"], o["name"], o["category_name"], status, o["detail"][:34]])
    print(_fmt_table(rows, ["编号", "用例", "类别", "结果", "说明"]))
    print()
    for iid, info in res["indicators"].items():
        print(f"  {iid} → {info['score']} 分（{info['detail']}）")
    rob = res["robustness"]
    print()
    print(f"  协议层：接受写入 {rob['writes_accepted']} 次，"
          f"拒绝异常请求 {rob['rejected']} 次，鉴权 {rob['auth_required']} 次")

    if args.json:
        import json as _json

        print(_json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_rubric(args) -> int:
    cfg = config.rubric()
    ahp = scoring.ahp_weights()
    print(f"指标体系：{cfg['meta']['name']}（{cfg['meta']['dimensions']} 维 "
          f"{cfg['meta']['items']} 项）")
    for dim in cfg["dimensions"]:
        print(f"\n【{dim['id']} {dim['name']}】权重 {ahp.weights[dim['id']]:.3f}")
        for item in dim["items"]:
            mode = "可实测" if item.get("observable") else "仅规范"
            print(f"  {item['id']:<3} {item['name']:<16} [{mode}]")
            for k, v in (item.get("anchor") or {}).items():
                print(f"       {k} 分：{v}")
    return 0


def cmd_serve(args) -> int:
    import uvicorn

    port = args.port or config.app_port()
    print(f"启动 Web 服务：http://127.0.0.1:{port}")
    uvicorn.run("icsaudit.api:app", host=args.host, port=port, log_level=args.log_level)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="icsaudit", description="工控协议安全性测评工具")
    p.add_argument("--version", action="version", version=f"icsaudit {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="对 pcap/pcapng/csv/hex 样本评分并排名")
    a.add_argument("paths", nargs="+", help="样本文件")
    a.add_argument("-o", "--out", help="输出目录（写 report.json / report.txt）")
    a.add_argument("--json", action="store_true", help="同时打印完整 JSON")
    a.set_defaults(func=cmd_analyze)

    f = sub.add_parser("frame", help="单帧十六进制速判")
    f.add_argument("hex", nargs="+", help="十六进制报文，可空格分隔")
    f.set_defaults(func=cmd_frame)

    pr = sub.add_parser("probe", help="通用探针：把会话重放到目标上看反应")
    pr.add_argument("pcap", help="样本文件")
    pr.add_argument("--target", required=False, default="127.0.0.1:502",
                    help="被测目标 host:port")
    pr.add_argument("--timeout", type=float, default=0.8)
    pr.add_argument("--max-pdus", type=int, default=30)
    pr.add_argument("--dry-run", action="store_true", help="只打印将要发送的 PDU")
    pr.add_argument("--json", action="store_true")
    pr.set_defaults(func=cmd_probe)

    pf = sub.add_parser("profile", help="为无基线协议生成能力基线脚手架")
    pf.add_argument("pcap")
    pf.add_argument("--id", default="", help="协议 id，默认取识别结果")
    pf.add_argument("--name", default="", help="协议显示名")
    pf.add_argument("--write", default="", help="写入文件路径（不给则打印到终端）")
    pf.set_defaults(func=cmd_profile)

    asr = sub.add_parser("assess", help="完整测评并生成档案包")
    asr.add_argument("paths", nargs="+")
    asr.add_argument("-o", "--out", default="archives")
    asr.add_argument("--label", default="")
    asr.add_argument("--no-samples", action="store_true", help="只存哈希，不存样本")
    asr.set_defaults(func=cmd_assess)

    vf = sub.add_parser("verify", help="复现校验：重跑档案并比对")
    vf.add_argument("archive")
    vf.set_defaults(func=cmd_verify)

    rg = sub.add_parser("range", help="工业场景靶场：跑攻击用例看工艺后果")
    rg.add_argument("--scenario", default="pumpstation")
    rg.add_argument("--protocol", default="modbus", choices=["modbus", "iec104", "s7comm"])
    rg.add_argument("--ticks", type=int, default=3)
    rg.add_argument("--json", action="store_true")
    rg.add_argument("--matrix", action="store_true", help="三协议横向矩阵")
    rg.set_defaults(func=cmd_range)

    r = sub.add_parser("rubric", help="打印 12 项指标全表")
    r.set_defaults(func=cmd_rubric)

    s = sub.add_parser("serve", help="启动 Web 服务")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=None)
    s.add_argument("--log-level", default="info")
    s.set_defaults(func=cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
