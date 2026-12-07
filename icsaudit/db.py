"""SQLite 持久化：项目、测评记录、基线对比。

为什么需要这一层：测评天然有对象（某站某台设备），对象有历史，历史能对比。
没有持久化，报告就只活在内存里，改完配置无法回看"分数变了没有"，
产品就停在"一次性判断"而不是"可追溯的过程"。

设计约束（对应机考断网场景）：
  本模块是**可选外壳**。任何函数抛错都不应影响"上传→评分→报告"主路径，
  调用方必须捕获并降级为临时报告。
"""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS project (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    note        TEXT DEFAULT '',
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assessment (
    id             TEXT PRIMARY KEY,
    project_id     TEXT,
    number         TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    rubric_version TEXT NOT NULL,
    sample_names   TEXT DEFAULT '',
    winner         TEXT DEFAULT '',
    winner_total   REAL DEFAULT 0,
    scores_json    TEXT NOT NULL,
    payload_json   TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_assess_project
    ON assessment(project_id, created_at);
"""


def db_path() -> Path:
    env = os.environ.get("ICSAUDIT_DB")
    p = Path(env) if env else (config.ROOT / "var" / "icsaudit.db")
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


@contextmanager
def _conn():
    c = sqlite3.connect(db_path(), timeout=5.0)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    finally:
        c.close()


def init() -> None:
    with _conn() as c:
        c.executescript(SCHEMA)


def rubric_version() -> str:
    try:
        return str(config.rubric()["meta"].get("version", "0.0"))
    except Exception:  # noqa: BLE001 - 版本读不到不该阻断主流程
        return "0.0"


# --------------------------------------------------------------------------- 项目


def create_project(name: str, note: str = "") -> str:
    pid = uuid.uuid4().hex[:10]
    with _conn() as c:
        c.execute(
            "INSERT INTO project(id, name, note, created_at) VALUES (?,?,?,?)",
            (pid, name.strip(), note.strip(), _now()),
        )
    return pid


def get_project(pid: str) -> dict | None:
    with _conn() as c:
        row = c.execute("SELECT * FROM project WHERE id=?", (pid,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["count"] = c.execute(
            "SELECT COUNT(*) FROM assessment WHERE project_id=?", (pid,)
        ).fetchone()[0]
        return d


def list_projects() -> list[dict]:
    with _conn() as c:
        rows = c.execute(
            """
            SELECT p.*,
                   (SELECT COUNT(*) FROM assessment a WHERE a.project_id = p.id) AS count,
                   (SELECT MAX(created_at) FROM assessment a WHERE a.project_id = p.id) AS last_at,
                   (SELECT winner FROM assessment a WHERE a.project_id = p.id
                     ORDER BY created_at DESC LIMIT 1) AS last_winner
            FROM project p ORDER BY p.created_at DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]


# ----------------------------------------------------------------------- 测评记录


def _num(x, n: int = 2):
    """安全取整。

    协议能被识别但没有任何可评项时 total 为 None，
    直接 round(None) 会让整个测评落库失败——外部样本里
    BACnet/EtherNet/IP 这类"认得出但缺能力基线"的协议正好走到这条路径。
    """
    return round(x, n) if isinstance(x, (int, float)) else None


def _compact(cmp) -> dict:
    return {
        "generated_at": cmp.generated_at,
        "weights": {k: round(v, 4) for k, v in cmp.weights.items()},
        "protocols": {
            k: {
                "name": r.display_name,
                "total": _num(r.total),
                "spec_total": _num(r.spec_total),
                "confidence": _num(r.confidence),
                "frames": r.frames_total,
                "dims": {d.id: _num(d.score, 1) for d in r.dimensions},
                "items": {i.id: i.score for i in r.all_items()},
            }
            for k, r in cmp.reports.items()
        },
        "ranking": [{"key": k, "total": _num(t)} for k, t in cmp.ranking],
    }


def add_assessment(
    project_id: str | None,
    cmp,
    sample_names: list[str],
    keep_payload: bool = True,
) -> dict:
    aid = uuid.uuid4().hex[:10]
    compact = _compact(cmp)
    winner_key, winner_total = cmp.ranking[0]
    number = _next_number(project_id)

    payload = json.dumps(cmp.to_dict(), ensure_ascii=False) if keep_payload else ""
    with _conn() as c:
        c.execute(
            """INSERT INTO assessment
               (id, project_id, number, created_at, rubric_version,
                sample_names, winner, winner_total, scores_json, payload_json)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                aid, project_id, number, _now(), rubric_version(),
                ",".join(sample_names[:6]), winner_key, round(winner_total, 2),
                json.dumps(compact, ensure_ascii=False), payload,
            ),
        )
    return {"id": aid, "number": number, "project_id": project_id}


def _next_number(project_id: str | None) -> str:
    date = datetime.now().strftime("%Y%m%d")
    if project_id:
        with _conn() as c:
            n = c.execute(
                "SELECT COUNT(*) FROM assessment WHERE project_id=?", (project_id,)
            ).fetchone()[0]
        tag = project_id[:4].upper()
    else:
        with _conn() as c:
            n = c.execute(
                "SELECT COUNT(*) FROM assessment WHERE project_id IS NULL"
            ).fetchone()[0]
        tag = "TMP"
    return f"ICS-{tag}-{date}-{n + 1:02d}"


def list_assessments(project_id: str | None) -> list[dict]:
    with _conn() as c:
        if project_id is None:
            rows = c.execute(
                "SELECT id,number,created_at,winner,winner_total,rubric_version,"
                "sample_names,scores_json FROM assessment WHERE project_id IS NULL "
                "ORDER BY created_at DESC LIMIT 50"
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT id,number,created_at,winner,winner_total,rubric_version,"
                "sample_names,scores_json FROM assessment WHERE project_id=? "
                "ORDER BY created_at DESC",
                (project_id,),
            ).fetchall()
    out = [dict(r) for r in rows]
    # 解析评分快照：项目页要按协议列出横向对比与单协议导出
    for item in out:
        item["scores"] = json.loads(item.pop("scores_json", None) or "{}")
    # 计算相对上一次的变化，供历史表展示
    for i, item in enumerate(out):
        prev = out[i + 1] if i + 1 < len(out) else None
        item["delta"] = round(item["winner_total"] - prev["winner_total"], 2) if prev else None
    return out


def get_assessment(aid: str) -> dict | None:
    with _conn() as c:
        row = c.execute("SELECT * FROM assessment WHERE id=?", (aid,)).fetchone()
    if row is None:
        return None
    d = dict(row)
    d["scores"] = json.loads(d.pop("scores_json") or "{}")
    d["payload"] = json.loads(d.pop("payload_json") or "null")
    return d


# ----------------------------------------------------------------------- 基线对比


def compare(base_id: str, target_id: str) -> dict | None:
    """两次测评的逐项差异。协议与指标都取并集，缺测的按空处理。"""
    base = get_assessment(base_id)
    target = get_assessment(target_id)
    if base is None or target is None:
        return None

    b, t = base["scores"], target["scores"]
    proto_keys = [p["key"] for p in t.get("ranking", [])] or list(t.get("protocols", {}))

    protocols = []
    for k in proto_keys:
        bp = b.get("protocols", {}).get(k) or {}
        tp = t.get("protocols", {}).get(k) or {}
        if not bp and not tp:
            continue
        items = []
        ids = sorted(set(bp.get("items") or {}) | set(tp.get("items") or {}))
        for iid in ids:
            before = (bp.get("items") or {}).get(iid)
            after = (tp.get("items") or {}).get(iid)
            items.append(
                {
                    "id": iid,
                    "before": before,
                    "after": after,
                    "delta": (after - before) if (before is not None and after is not None) else None,
                }
            )
        protocols.append(
            {
                "key": k,
                "name": tp.get("name") or bp.get("name") or k,
                "total_before": bp.get("total"),
                "total_after": tp.get("total"),
                "total_delta": (
                    round(tp.get("total", 0) - bp.get("total", 0), 2)
                    if bp.get("total") is not None and tp.get("total") is not None
                    else None
                ),
                "dims": [
                    {
                        "id": d,
                        "before": (bp.get("dims") or {}).get(d),
                        "after": (tp.get("dims") or {}).get(d),
                        "delta": (
                            round((tp.get("dims") or {}).get(d, 0) - (bp.get("dims") or {}).get(d, 0), 1)
                            if (bp.get("dims") or {}).get(d) is not None
                            and (tp.get("dims") or {}).get(d) is not None
                            else None
                        ),
                    }
                    for d in ("A", "E", "I", "L")
                ],
                "items": items,
            }
        )

    changed = sum(
        1 for p in protocols for it in p["items"] if it["delta"] not in (None, 0)
    )
    return {
        "base": {
            "id": base["id"],
            "number": base["number"],
            "at": base["created_at"],
            "rubric": base["rubric_version"],
        },
        "target": {
            "id": target["id"],
            "number": target["number"],
            "at": target["created_at"],
            "rubric": target["rubric_version"],
        },
        "protocols": protocols,
        "changed_items": changed,
        "rubric_same": base["rubric_version"] == target["rubric_version"],
    }


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")
