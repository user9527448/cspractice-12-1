"""FastAPI 应用：Web 界面 + REST API。

设计要点（对应课程设计的硬要求）：
  P2  端口、日志级别、上传上限全部来自环境变量，仓库内无口令
  P3  同一内核既暴露 REST（/api/v1/*），也有 /docs 自动接口文档
  P4  面向用户的输出：Web 页面 + HTML/JSON/XLSX 导出
  P7  系统信息页把版本、Python 版本、权重、局限全部摊开

前端零外部依赖：CSS 内联、图表是服务端算好的 SVG，断网可用。
"""

from __future__ import annotations

import io
import platform
import threading
import uuid
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from . import __version__, config
from .core import analyze, recommend, scoring
from .core.model import Comparison
from .web import charts, compare

TEMPLATES_DIR = Path(__file__).resolve().parent / "web" / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.globals["app_version"] = __version__

app = FastAPI(
    title="icsaudit — 工控协议安全性测评工具",
    version=__version__,
    description="4 维 12 项指标体系 + 多协议横向对比",
)

# --------------------------------------------------------------------- 结果缓存

_STORE: OrderedDict[str, dict] = OrderedDict()
_LOCK = threading.Lock()
MAX_STORED = 20


def _put(rid: str, payload: dict) -> None:
    with _LOCK:
        _STORE[rid] = payload
        while len(_STORE) > MAX_STORED:
            _STORE.popitem(last=False)


def _get(rid: str) -> dict:
    with _LOCK:
        item = _STORE.get(rid)
    if item is None:
        raise HTTPException(status_code=404, detail=f"报告 {rid} 不存在或已过期")
    return item


# --------------------------------------------------------------------- 视图组装


def _item_view(item) -> dict:
    return {
        "id": item.id,
        "name": item.name,
        "score": item.score,
        "spec": item.spec_score,
        "observed": item.observed_score,
        "basis": item.basis,
        "conf": round(item.confidence, 2),
        "evidence": item.evidence,
        "rationale": item.rationale,
        "anchor": item.anchor,
    }


def build_view(cmp: Comparison) -> dict:
    """把 Comparison 摊平成模板友好的结构。"""
    reports = [cmp.reports[k] for k, _ in cmp.ranking]

    ranking = []
    for rank, (key, total) in enumerate(cmp.ranking, 1):
        r = cmp.reports[key]
        d = {x.id: x.score for x in r.dimensions}
        ranking.append(
            {
                "rank": rank,
                "key": key,
                "name": r.display_name,
                "color": charts.PROTOCOL_COLORS.get(key, "#334155"),
                "A": round(d.get("A", 0), 1),
                "E": round(d.get("E", 0), 1),
                "I": round(d.get("I", 0), 1),
                "L": round(d.get("L", 0), 1),
                "total": round(total, 2),
                "spec_total": round(r.spec_total, 2),
                "conf": round(r.confidence, 2),
                "frames": r.frames_total,
                "decode": round(r.decode_rate, 3),
            }
        )

    protocols = []
    for r in reports:
        dims = []
        for dim in r.dimensions:
            dims.append(
                {
                    "id": dim.id,
                    "name": dim.name,
                    "weight": round(dim.weight, 3),
                    "score": round(dim.score, 1),
                    "conf": round(dim.confidence, 2),
                    "items": [_item_view(i) for i in dim.items],
                }
            )
        advice = recommend.suggest(r, cmp.weights)
        protocols.append(
            {
                "key": r.key,
                "name": r.display_name,
                "total": round(r.total, 2),
                "spec_total": round(r.spec_total, 2),
                "conf": round(r.confidence, 2),
                "frames": r.frames_total,
                "decode": round(r.decode_rate, 3),
                "notes": r.notes,
                "dims": dims,
                "advice": advice,
            }
        )

    radar = charts.radar(
        [
            {
                "key": r.key,
                "name": r.display_name,
                "values": {d.id: d.score for d in r.dimensions},
            }
            for r in reports
        ]
    )

    return {
        "generated_at": cmp.generated_at,
        "weights": {k: round(v, 3) for k, v in cmp.weights.items()},
        "ahp": cmp.ahp_meta,
        "ranking": ranking,
        "protocols": protocols,
        "radar": radar,
        "dim_bars": charts.dim_bars(reports, cmp.weights),
        "matrix": compare.build(cmp),
        "robustness": cmp.robustness,
        "spec_order": [cmp.reports[k].display_name for k, _ in cmp.spec_ranking],
        "sample_files": [Path(p).name for p in cmp.sample_files],
    }


def _run_analysis(paths: list[Path]) -> tuple[str, Comparison]:
    cmp = analyze.analyze_paths(paths)
    rid = uuid.uuid4().hex[:12]
    _put(rid, {"cmp": cmp, "created": datetime.now()})
    return rid, cmp


# ------------------------------------------------------------------------- 页面


@app.get("/", response_class=HTMLResponse)
def page_index(request: Request):
    presets = [p.name for p in config.preset_samples()]
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "active": "analyze",
            "presets": presets,
            "max_mb": config.max_upload_mb(),
            "port": config.app_port(),
        },
    )


@app.post("/analyze")
async def do_analyze(
    request: Request,
    files: list[UploadFile] | None = File(default=None),
    preset: str = Form(default=""),
):
    uploads = [f for f in (files or []) if f and f.filename]
    tmp_dir: Path | None = None
    saved: list[Path] = []

    try:
        if preset:
            saved = config.preset_samples()
            if not saved:
                raise ValueError("内置样本缺失，请改用上传")
        elif uploads:
            import tempfile

            tmp_dir = Path(tempfile.mkdtemp(prefix="icsaudit_"))
            total = 0
            limit = config.max_upload_mb() * 1024 * 1024
            for uf in uploads:
                data = await uf.read()
                total += len(data)
                if total > limit:
                    raise ValueError(f"上传总大小超过 {config.max_upload_mb()} MB 限制")
                if not data:
                    continue
                name = Path(uf.filename or "sample.bin").name
                dest = tmp_dir / name
                dest.write_bytes(data)
                saved.append(dest)
            if not saved:
                raise ValueError("上传的文件都是空的")
        else:
            raise ValueError("请选择要评测的样本文件")

        rid, _ = _run_analysis(saved)
        return RedirectResponse(url=f"/report/{rid}", status_code=303)

    except Exception as exc:  # noqa: BLE001 - 所有失败都要回页面，不能 500 白屏
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "active": "analyze",
                "presets": [p.name for p in config.preset_samples()],
                "max_mb": config.max_upload_mb(),
                "port": config.app_port(),
                "error": str(exc),
            },
            status_code=400,
        )
    finally:
        for uf in uploads:
            try:
                await uf.close()
            except Exception:  # noqa: BLE001, S110
                pass


@app.get("/report/{rid}", response_class=HTMLResponse)
def page_report(request: Request, rid: str):
    payload = _get(rid)
    view = build_view(payload["cmp"])
    return templates.TemplateResponse(
        request, "report.html", {"active": "analyze", "rid": rid, "v": view}
    )


@app.get("/frame", response_class=HTMLResponse)
def page_frame(request: Request):
    return templates.TemplateResponse(
        request, "frame.html", {"active": "frame", "hex": "", "result": None}
    )


@app.post("/frame", response_class=HTMLResponse)
def do_frame(request: Request, payload: str = Form(default="")):
    text = (payload or "").strip()
    result = None
    error = None
    if not text:
        error = "请粘贴十六进制报文"
    else:
        try:
            result = analyze.parse_single(text)
        except Exception as exc:  # noqa: BLE001
            error = str(exc)
    return templates.TemplateResponse(
        request,
        "frame.html",
        {"active": "frame", "hex": payload, "result": result, "error": error},
    )


@app.get("/system", response_class=HTMLResponse)
def page_system(request: Request):
    ahp = scoring.ahp_weights()
    cfg = config.rubric()
    kb = config.spec_kb()
    return templates.TemplateResponse(
        request,
        "system.html",
        {
            "active": "system",
            "version": __version__,
            "python": platform.python_version(),
            "platform": f"{platform.system()} {platform.release()}",
            "data_dir": str(config.DATA_DIR),
            "ahp": ahp,
            "rubric": cfg,
            "spec": kb,
            "port": config.app_port(),
            "max_mb": config.max_upload_mb(),
        },
    )


# --------------------------------------------------------------------------- API


@app.get("/api/v1/health")
def api_health():
    return {
        "status": "ok",
        "version": __version__,
        "python": platform.python_version(),
        "protocols": list(config.PROTOCOLS),
    }


@app.get("/api/v1/rubric")
def api_rubric():
    ahp = scoring.ahp_weights()
    return {
        "meta": config.rubric()["meta"],
        # 不在这里四舍五入：调用方可能要校验权重和为 1
        "weights": ahp.weights,
        "ahp": ahp.to_dict(),
        "dimensions": config.rubric()["dimensions"],
    }


@app.post("/api/v1/analyze")
async def api_analyze(files: list[UploadFile] = File(...)):
    """上传 pcap/pcapng/csv/hex，返回完整评分 JSON。"""
    import tempfile

    tmp_dir = Path(tempfile.mkdtemp(prefix="icsaudit_api_"))
    saved: list[Path] = []
    for uf in files:
        data = await uf.read()
        if not data:
            continue
        dest = tmp_dir / Path(uf.filename or "s.bin").name
        dest.write_bytes(data)
        saved.append(dest)
    if not saved:
        raise HTTPException(status_code=400, detail="没有可解析的文件")
    try:
        rid, cmp = _run_analysis(saved)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"解析失败：{exc}") from exc
    return {"report_id": rid, **cmp.to_dict()}


@app.post("/api/v1/frame/parse")
def api_frame(payload: dict):
    text = (payload or {}).get("hex", "")
    if not text:
        raise HTTPException(status_code=400, detail="缺少 hex 字段")
    try:
        return analyze.parse_single(text)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/v1/reports/{rid}")
def api_report(rid: str):
    return _get(rid)["cmp"].to_dict()


@app.get("/api/v1/reports/{rid}/export")
def api_export(rid: str, fmt: str = "json"):
    payload = _get(rid)
    cmp: Comparison = payload["cmp"]
    fmt = fmt.lower()

    if fmt == "json":
        return JSONResponse(
            cmp.to_dict(),
            headers={"Content-Disposition": f'attachment; filename="icsaudit-{rid}.json"'},
        )

    if fmt == "html":
        view = build_view(cmp)
        html = templates.get_template("report.html").render(
            {"active": "analyze", "rid": rid, "v": view, "standalone": True}
        )
        return Response(
            content=html.encode("utf-8"),
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="icsaudit-{rid}.html"'},
        )

    if fmt == "xlsx":
        data = _export_xlsx(cmp)
        return Response(
            content=data,
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="icsaudit-{rid}.xlsx"'},
        )

    raise HTTPException(status_code=400, detail="fmt 只支持 json / html / xlsx")


def _export_xlsx(cmp: Comparison) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill

    wb = Workbook()
    head_fill = PatternFill("solid", fgColor="1E293B")
    head_font = Font(color="FFFFFF", bold=True)
    order = [k for k, _ in cmp.ranking]

    ws = wb.active
    ws.title = "概览"
    ws.append(["排名", "协议", "认证", "加密", "完整性", "可审计", "总分", "规范基线", "置信度", "样本帧"])
    for rank, (key, total) in enumerate(cmp.ranking, 1):
        r = cmp.reports[key]
        d = {x.id: x.score for x in r.dimensions}
        ws.append([
            rank, r.display_name,
            round(d.get("A", 0), 2), round(d.get("E", 0), 2),
            round(d.get("I", 0), 2), round(d.get("L", 0), 2),
            round(total, 2), round(r.spec_total, 2),
            round(r.confidence, 2), r.frames_total,
        ])

    # 评分矩阵：12 项 × 各协议得分（外加规范分对照）
    ws2 = wb.create_sheet("评分矩阵")
    ws2.append(["维度", "编号", "指标", "方式", *[cmp.reports[k].display_name for k in order], "规范基线"])
    for dim, item in _iter_rubric():
        scores = []
        for key in order:
            found = next(
                (i for i in cmp.reports[key].all_items() if i.id == item["id"]), None
            )
            scores.append(found.score if found else "")
        spec = next(
            (i.spec_score for i in cmp.reports[order[0]].all_items() if i.id == item["id"]), "")
        ws2.append([
            f"{dim}", item["id"], item["name"],
            "实测" if item.get("observable") else "规范",
            *scores, spec,
        ])

    # 逐项对比：一行一项，三协议并排 + 极差（对应报告页的矩阵视图）
    matrix = compare.build(cmp)
    wsc = wb.create_sheet("逐项对比")
    wsc.append([
        "维度", "编号", "指标",
        *[p["name"] for p in matrix["protocols"]],
        "极差", "并列/单列",
    ])
    for g in matrix["groups"]:
        for it in g["items"]:
            wsc.append([
                g["name"], it["id"], it["name"],
                *[r["score"] for r in it["rows"]],
                it["delta"], "并列" if it["tie"] else "有差异",
            ])

    ws3 = wb.create_sheet("证据链")
    ws3.append(["协议", "编号", "指标", "得分", "规范分", "依据", "置信度", "证据"])
    for key in order:
        r = cmp.reports[key]
        for item in r.all_items():
            ws3.append([
                r.display_name, item.id, item.name, item.score, item.spec_score,
                "实测" if item.basis == "sample" else "规范",
                round(item.confidence, 2), "；".join(item.evidence),
            ])

    widths = {"A": 10, "B": 26, "C": 44, "D": 12, "E": 14, "F": 14, "G": 14, "H": 70}
    for sheet in (ws, ws2, wsc, ws3):
        for cell in sheet[1]:
            cell.fill = head_fill
            cell.font = head_font
            cell.alignment = Alignment(vertical="center", wrap_text=True)
        sheet.freeze_panes = "A2"
        for col, width in widths.items():
            sheet.column_dimensions[col].width = width

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _iter_rubric():
    for dim in config.rubric()["dimensions"]:
        for item in dim["items"]:
            yield f"{dim['id']} {dim['name']}", item


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=config.app_port())
