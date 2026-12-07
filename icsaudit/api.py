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
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__, config, db
from .core import analyze, profile, recommend, scoring
from .core import archive as archive_mod
from .core.model import Comparison
from .range import runner as range_runner
from .web import charts, compare

TEMPLATES_DIR = Path(__file__).resolve().parent / "web" / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.globals["app_version"] = __version__

# 持久化是可选外壳：初始化失败只能影响项目/历史功能，
# 绝不能影响"上传 → 评分 → 报告"这条主路径（机考环境可能只读或无盘）。
_DB_OK = True
try:
    db.init()
except Exception as _exc:  # noqa: BLE001
    _DB_OK = False
    _DB_ERROR = str(_exc)
else:
    _DB_ERROR = ""

app = FastAPI(
    title="icsaudit — 工控协议安全性测评工具",
    version=__version__,
    description="4 维 12 项指标体系 + 多协议横向对比",
)

STATIC_DIR = Path(__file__).resolve().parent / "web" / "static"
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# --------------------------------------------------------------------- 结果缓存

_STORE: OrderedDict[str, dict] = OrderedDict()
_LOCK = threading.Lock()
MAX_STORED = 20
ARCHIVE_DIR = config.ROOT / "var" / "archives"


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


def _r(x, n: int = 1):
    """安全取整：能被识别但缺能力基线的协议，维度分与总分为 None。

    直接 round(None) 会让整个报告页 500——这不是边角情况，
    外部样本里 BACnet / EtherNet/IP / FINS 都会走到这条路径。
    """
    return round(x, n) if isinstance(x, int | float) else None


def build_view(cmp: Comparison) -> dict:
    """把 Comparison 摊平成模板友好的结构。

    展示层只用数字：缺能力基线导致维度分为 None 时，图上按 0 画，
    同时把"哪几维不可评"单独记下来给页面标注——否则 None 会渗到
    雷达图、条形图、最强维统计等所有下游，逐处补空值判断不可维护。
    """
    reports = [cmp.reports[k] for k, _ in cmp.ranking]
    if not reports:
        # 本次样本里没有任何已知协议（如 EtherCAT / POWERLINK 这类二层协议）。
        # 明确告知"没认出来"，而不是拿规范基线凑一份看起来完整的报告。
        unk = cmp.reports.get("unknown")
        return {
            "empty": True,
            "unknown_frames": unk.frames_total if unk else 0,
            "ranking": [], "protocols": [], "matrix": None,
            "unassessable": [],
            "generated_at": cmp.generated_at,
            "sample_files": [],
        }
    # 覆盖率不足一半的协议：证据只支撑少数几项，给总分是假精确，
    # 且不同协议会得出雷同分数（结构推断的可辨识度本来就低）。
    # 这类协议不参与排名，单列"证据不足"，并说明缺什么。
    # 覆盖率不足一半的协议：证据只支撑少数几项，给精确总分是假精确，
    # 但也不能把它们踢出排名——只剩它们时会导致空排名、页面崩。
    # 处理方式是保留条目并打标记，页面显示"证据不足"而不是一个精确数字。
    unassessable = [
        {"name": r.display_name, "known": r.known_items,
         "coverage": round(r.coverage, 3), "frames": r.frames_total}
        for r in reports
        if r.total is None or r.coverage < 0.5
    ]

    # 覆盖率不足的协议排在后面：它们的参考分只由 4 项推断得出，
    # 若按分数直接排，会压过证据完整的协议（28.7 分但只有 4/12 项）。
    ordered = sorted(
        ((k, t) for k, t in cmp.ranking if t is not None),
        key=lambda kv: ((cmp.reports[kv[0]].coverage or 0) < 0.5, -kv[1]),
    )
    ranking = []
    for rank, (key, total) in enumerate(ordered, 1):
        r = cmp.reports[key]
        if total is None:
            continue
        d = {x.id: (x.score if x.score is not None else 0.0) for x in r.dimensions}
        ranking.append(
            {
                "rank": rank,
                "key": key,
                "name": r.display_name,
                "color": charts.PROTOCOL_COLORS.get(key, "#334155"),
                "A": _r(d.get("A")),
                "E": _r(d.get("E")),
                "I": _r(d.get("I")),
                "L": _r(d.get("L")),
                "total": _r(total, 2),
                "spec_total": _r(r.spec_total, 2),
                "conf": _r(r.confidence, 2),
                "frames": r.frames_total,
                "decode": _r(r.decode_rate, 3),
                "coverage": _r(r.coverage, 3),
                "insufficient": (r.coverage or 0) < 0.5,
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
                    "weight": _r(dim.weight, 3),
                    "score": _r(dim.score) if dim.score is not None else 0.0,
                    "na": dim.score is None,
                    "conf": round(dim.confidence, 2),
                    "items": [_item_view(i) for i in dim.items],
                }
            )
        advice = recommend.suggest(r, cmp.weights)
        protocols.append(
            {
                "key": r.key,
                "name": r.display_name,
                "total": _r(r.total, 2),
                "spec_total": _r(r.spec_total, 2),
                "conf": _r(r.confidence, 2),
                "frames": r.frames_total,
                "decode": _r(r.decode_rate, 3),
                "coverage": _r(r.coverage, 3),
                "insufficient": (r.coverage or 0) < 0.5,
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
        "unassessable": unassessable,
        "generated_at": cmp.generated_at,
        "weights": {k: round(v, 3) for k, v in cmp.weights.items()},
        "ahp": cmp.ahp_meta,
        "ranking": ranking,
        "protocols": protocols,
        "radar": radar,
        "dim_bars": charts.dim_bars(reports, cmp.weights),
        "matrix": compare.build(cmp),
        "selection": recommend.selection(cmp),
        "robustness": cmp.robustness,
        "spec_order": [cmp.reports[k].display_name for k, _ in cmp.spec_ranking],
        "sample_files": [Path(p).name for p in cmp.sample_files],
    }


def _run_analysis(
    paths: list[Path],
    project_id: str | None = None,
    sample_names: list[str] | None = None,
) -> tuple[str, Comparison]:
    cmp = analyze.analyze_paths(paths)
    rid = uuid.uuid4().hex[:12]

    meta: dict = {"number": None, "project_id": project_id, "prev_id": None, "db_error": ""}
    if _DB_OK:
        try:
            rec = db.add_assessment(
                project_id, cmp, sample_names or [Path(p).name for p in paths]
            )
            meta.update(rec)
            if project_id:
                hist = db.list_assessments(project_id)
                if len(hist) > 1:
                    meta["prev_id"] = hist[1]["id"]
        except Exception as exc:  # noqa: BLE001 - 归档失败不阻断出报告
            meta["db_error"] = str(exc)

    # 落档案：可留档、可复现的前提
    try:
        arc = archive_mod.write(cmp, [Path(p) for p in paths], ARCHIVE_DIR,
                                label=sample_names[0] if sample_names else "")
        meta["archive_id"] = arc.name
    except Exception as exc:  # noqa: BLE001 - 档案失败不影响出报告
        meta["archive_error"] = str(exc)

    _put(rid, {"cmp": cmp, "created": datetime.now(), **meta})
    return rid, cmp


# ------------------------------------------------------------------------- 页面


def _project_options() -> list[dict]:
    """项目下拉选项。数据库不可用时返回空列表，页面照常渲染。"""
    if not _DB_OK:
        return []
    try:
        return [{"id": p["id"], "name": p["name"]} for p in db.list_projects()]
    except Exception:  # noqa: BLE001
        return []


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
            "projects": _project_options(),
            "db_ok": _DB_OK,
        },
    )


@app.post("/analyze")
async def do_analyze(
    request: Request,
    files: list[UploadFile] | None = File(default=None),
    preset: str = Form(default=""),
    project_id: str = Form(default=""),
    project_name: str = Form(default=""),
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

        pid = (project_id or "").strip() or None
        if not pid and (project_name or "").strip():
            pid = db.create_project(project_name.strip())

        rid, _ = _run_analysis(
            saved, project_id=pid, sample_names=[p.name for p in saved]
        )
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
                "projects": _project_options(),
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
    proj = None
    if payload.get("project_id"):
        try:
            proj = db.get_project(payload["project_id"])
        except Exception:  # noqa: BLE001
            proj = None
    if view.get("empty"):
        return templates.TemplateResponse(
            request,
            "report_empty.html",
            {
                "active": "analyze",
                "rid": rid,
                "generated_at": view["generated_at"],
                "unknown_frames": view["unknown_frames"],
                "sample_files": payload.get("sample_names") or [],
                "protocols_registered": [p.name for p in profile.load()],
            },
        )

    return templates.TemplateResponse(
        request,
        "report.html",
        {
            "active": "analyze",
            "rid": rid,
            "v": view,
            "aid": payload.get("id"),
            "number": payload.get("number"),
            "project": proj,
            "prev_id": payload.get("prev_id"),
            "db_error": payload.get("db_error") or "",
            "archive_id": payload.get("archive_id"),
            "archive_error": payload.get("archive_error") or "",
            "rubric_version": db.rubric_version(),
        },
    )


# ------------------------------------------------------------- 项目 / 历史 / 对比


@app.get("/projects", response_class=HTMLResponse)
def page_projects(request: Request):
    items: list[dict] = []
    recent: list[dict] = []
    err = _DB_ERROR
    if _DB_OK:
        try:
            items = db.list_projects()
            recent = db.list_assessments(None)
        except Exception as exc:  # noqa: BLE001
            err = str(exc)
    return templates.TemplateResponse(
        request,
        "projects.html",
        {"active": "projects", "projects": items, "recent": recent, "error": err},
    )


@app.post("/projects")
def create_project_form(
    name: str = Form(default=""),
    note: str = Form(default=""),
):
    if not name.strip():
        return RedirectResponse(url="/projects", status_code=303)
    try:
        pid = db.create_project(name, note)
    except Exception:  # noqa: BLE001
        return RedirectResponse(url="/projects", status_code=303)
    return RedirectResponse(url=f"/projects/{pid}", status_code=303)


@app.get("/projects/{pid}", response_class=HTMLResponse)
def page_project(request: Request, pid: str):
    try:
        proj = db.get_project(pid)
        hist = db.list_assessments(pid) if proj else []
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"数据库不可用：{exc}") from exc
    if proj is None:
        raise HTTPException(status_code=404, detail="项目不存在")
    # 最近一次测评的协议对比（取自库内评分快照，重启后仍可用）
    proto_rows, latest_aid = [], None
    if hist:
        latest_aid = hist[0]["id"]
        sc = hist[0].get("scores") or {}
        order = [x["key"] for x in sc.get("ranking", [])]
        for idx, key in enumerate(order, 1):
            info = (sc.get("protocols") or {}).get(key) or {}
            proto_rows.append({
                "rank": idx,
                "key": key,
                "name": info.get("name") or key,
                "total": info.get("total"),
                "dims": info.get("dims") or {},
                "items": info.get("items") or {},
                "frames": info.get("frames"),
            })

    return templates.TemplateResponse(
        request,
        "project.html",
        {
            "active": "projects",
            "p": proj,
            "history": hist,
            "protocols": proto_rows,
            "latest_aid": latest_aid,
            "rubric_version": db.rubric_version(),
            "pair": (hist[0]["id"], hist[1]["id"]) if len(hist) > 1 else None,
        },
    )


@app.get("/api/v1/assessments/{aid}/protocol/{key}/export")
def api_single_protocol(aid: str, key: str, fmt: str = "html"):
    """按单协议导出测评结果（数据取自库内评分快照，不依赖内存缓存）。"""
    try:
        rec = db.get_assessment(aid)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"数据库不可用：{exc}") from exc
    if rec is None:
        raise HTTPException(status_code=404, detail="测评记录不存在")
    sc = rec.get("scores") or {}
    info = (sc.get("protocols") or {}).get(key)
    if info is None:
        raise HTTPException(status_code=404, detail=f"该次测评不含协议 {key}")

    order = [x["key"] for x in sc.get("ranking", [])]
    rank = order.index(key) + 1 if key in order else None
    doc = {
        "assessment_id": aid,
        "number": rec.get("number"),
        "generated_at": rec.get("created_at"),
        "rubric_version": db.rubric_version(),
        "protocol": key,
        "name": info.get("name"),
        "rank": rank,
        "ranked_of": len(order),
        "total": info.get("total"),
        "dims": info.get("dims"),
        "items": info.get("items"),
        "frames": info.get("frames"),
        "weights": sc.get("weights"),
        "ranking": sc.get("ranking"),
    }
    if fmt == "json":
        return JSONResponse(doc)
    if fmt != "html":
        raise HTTPException(status_code=400, detail="fmt 仅支持 html 或 json")

    dims = doc["dims"] or {}
    rows = "".join(
        f"<tr><td>{k}</td><td style='text-align:right'>{v}</td></tr>"
        for k, v in dims.items()
    )
    items = doc["items"] or {}
    item_rows = "".join(
        f"<tr><td>{k}</td><td style='text-align:right'>{v}</td></tr>"
        for k, v in items.items()
    )
    html = f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<title>{doc['name']} 单协议测评报告</title>
<style>
 body{{font:14px/1.7 system-ui,"Microsoft YaHei";max-width:820px;margin:32px auto;padding:0 20px;color:#0f172a}}
 h1{{font-size:20px;margin:0 0 4px}} .meta{{color:#64748b;font-size:12px;margin-bottom:20px}}
 table{{border-collapse:collapse;width:100%;margin:10px 0 18px}}
 th,td{{border:1px solid #e2e8f0;padding:6px 10px;font-size:13px}}
 th{{background:#f8fafc;text-align:left}} .big{{font-size:30px;font-weight:700}}
 h2{{font-size:15px;margin:22px 0 6px}}
</style>
<h1>{doc['name']} · 单协议测评报告</h1>
<div class="meta">测评编号 {doc['number']}　报告 {doc['assessment_id']}　规则版本 v{doc['rubric_version']}　生成于 {doc['generated_at']}</div>
<div class="big">{doc['total']}</div>
<div class="meta">总分（0–100）　排名 {doc['rank']} / {doc['ranked_of']}</div>
<h2>四维得分</h2><table><tr><th>维度</th><th style="text-align:right">得分</th></tr>{rows}</table>
<h2>12 项细则</h2><table><tr><th>指标</th><th style="text-align:right">得分</th></tr>{item_rows}</table>
<h2>本次测评的横向对比</h2>
<table><tr><th>排名</th><th>协议</th><th style="text-align:right">总分</th></tr>
{''.join(f"<tr><td>{i}</td><td>{x['key']}</td><td style='text-align:right'>{x['total']}</td></tr>" for i, x in enumerate(sc.get('ranking', []), 1))}
</table>
</html>"""
    return Response(content=html, media_type="text/html; charset=utf-8")


@app.get("/compare", response_class=HTMLResponse)
def page_compare(request: Request, base: str = "", target: str = ""):
    if not base or not target:
        return RedirectResponse(url="/projects", status_code=303)
    try:
        data = db.compare(base, target)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"数据库不可用：{exc}") from exc
    if data is None:
        raise HTTPException(status_code=404, detail="测评记录不存在")
    return templates.TemplateResponse(
        request, "compare.html", {"active": "projects", "d": data}
    )


@app.get("/api/v1/reports/{rid}/archive")
def api_archive(rid: str):
    """把档案包打包成 zip 下载。"""
    import io as _io
    import zipfile

    payload = _get(rid)
    aid = payload.get("archive_id")
    if not aid:
        raise HTTPException(status_code=404, detail="本次评测没有生成档案包")
    root = ARCHIVE_DIR / aid
    if not root.exists():
        raise HTTPException(status_code=404, detail="档案包已不存在")

    buf = _io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(root.rglob("*")):
            if f.is_file():
                zf.write(f, f.relative_to(ARCHIVE_DIR))
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{aid}.zip"'},
    )


@app.get("/verify/{aid}", response_class=HTMLResponse)
def page_verify(request: Request, aid: str):
    root = ARCHIVE_DIR / aid
    if not root.exists():
        raise HTTPException(status_code=404, detail="档案包不存在")
    try:
        res = archive_mod.verify(root)
    except Exception as exc:  # noqa: BLE001
        res = {"ok": False, "reason": f"复现失败：{exc}"}
    return templates.TemplateResponse(
        request, "verify.html", {"active": "analyze", "aid": aid, "r": res}
    )


@app.get("/range")
def legacy_range():
    """旧入口：靶场已与 3D 仿真合并，永久跳转。"""
    return RedirectResponse("/range3d", status_code=308)


@app.get("/api/v1/range/timeline")
def api_range_timeline(protocol: str = "modbus", attack: str = ""):
    """工艺时间线：正常流程若干帧 + 攻击后若干帧，供前端回放。"""
    if protocol not in ("modbus", "iec104", "s7comm"):
        raise HTTPException(status_code=400, detail="不支持的协议")
    try:
        return range_runner.run_timeline("pumpstation", protocol, attack)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/chain", response_class=HTMLResponse)
def page_chain(request: Request):
    """攻击链路：每条用例从协议缺陷走到业务影响的六段因果链。"""
    import yaml as _yaml

    from .range import scenario as scenario_mod

    attacks = scenario_mod.load_attacks("pumpstation")
    cov_path = config.DATA_DIR / "coverage.yaml"
    coverage = []
    if cov_path.exists():
        coverage = _yaml.safe_load(cov_path.read_text(encoding="utf-8")).get("techniques", [])

    stages = [
        {"en": "Defect", "zh": "协议缺陷", "desc": "缺哪项安全机制，对应哪个指标"},
        {"en": "Technique", "zh": "利用技术", "desc": "ATT&CK for ICS 技术编号"},
        {"en": "Action", "zh": "攻击动作", "desc": "实际下发的报文与操作"},
        {"en": "Reaction", "zh": "设备反应", "desc": "设备/协议层接受还是拒绝"},
        {"en": "Process", "zh": "工艺后果", "desc": "工艺变量与告警如何变化"},
        {"en": "Business", "zh": "业务影响", "desc": "对生产、环境、安全的影响"},
    ]
    fields = [("协议缺陷", "defect"), ("利用技术", "technique"), ("攻击动作", "action"),
              ("设备反应", "reaction"), ("工艺后果", "process"), ("业务影响", "business")]
    return templates.TemplateResponse(
        request, "chain.html",
        {"active": "chain", "attacks": attacks, "coverage": coverage,
         "stages": stages, "chain_fields": fields},
    )


@app.get("/range3d", response_class=HTMLResponse)
def page_range3d(request: Request, matrix: str = ""):
    """场景靶场：3D 工艺演示 + 三协议攻击矩阵，一个入口两件事。"""
    from .range import scenario as scenario_mod

    sc, _bind = scenario_mod.load_scenario("pumpstation")
    attacks = scenario_mod.load_attacks("pumpstation")
    result, error = None, None
    if matrix in ("modbus", "iec104", "s7comm"):
        try:
            result = range_runner.run("pumpstation", matrix)
        except Exception as exc:  # noqa: BLE001
            error = str(exc)
    chains = {a["id"]: {"name": a.get("name", ""), "chain": a.get("chain", {})}
              for a in attacks}
    return templates.TemplateResponse(
        request, "range3d.html",
        {"active": "range3d", "attacks": attacks, "sc": sc, "chains": chains,
         "result": result, "matrix_proto": matrix, "error": error},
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
        # 协议清单来自画像文件，新增协议不需要改这里
        "protocols": [p.id for p in profile.load()],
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
