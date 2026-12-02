"""档案包：把一次测评固化成一个可复核、可对比、可长期保存的目录。

为什么必须有：
  "可验证"不是靠信任，而是靠"你拿这个包，重跑一遍，结果一样"。
  所以档案必须自带样本、规则版本、工具版本与全部证据，
  否则三个月后没人能回答"这分怎么来的"。

包结构：
  ASM-xxx/
    manifest.json    元数据 + 样本哈希 + 版本
    evidence.jsonl   结构化证据，一行一条
    findings.json    12 项判定（分数 + 结论 + 证据引用）
    scores.json      维度分 / 总分 / 排名
    samples/         原始样本（默认保存，可关闭）
"""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime
from pathlib import Path

from .. import __version__, config
from . import evidence as ev
from . import rubric as rubric_mod


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _method_for(basis: str) -> str:
    return {"sample": "capture", "active": "probe"}.get(basis, "doc")


def _rule_for(item_id: str) -> str:
    for _dim, item in rubric_mod.iter_items():
        if item["id"] == item_id:
            return str(item.get("rule") or "")
    return ""


def collect(cmp, sample_names: list[str] | None = None) -> list[ev.Evidence]:
    """从一次评测结果里抽出全部证据。"""
    out: list[ev.Evidence] = []
    for _key in [k for k, _ in cmp.ranking]:
        rep = cmp.reports[_key]
        seq = 0
        for item in rep.all_items():
            seq += 1
            sample = sample_names[0] if sample_names else ""
            out.append(
                ev.from_item_result(
                    item,
                    seq=seq,
                    method=_method_for(item.basis),
                    rule=_rule_for(item.id),
                    sample=sample,
                    tool=__version__,
                    rubric=str(config.rubric()["meta"].get("version", "")),
                )
            )
    return out


def write(
    cmp,
    sample_paths: list[Path],
    out_dir: Path,
    assessment_id: str | None = None,
    keep_samples: bool = True,
    label: str = "",
) -> Path:
    """写出档案包，返回目录。"""
    aid = assessment_id or f"ASM-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    root = Path(out_dir) / aid
    root.mkdir(parents=True, exist_ok=True)

    names = [p.name for p in sample_paths]
    evidence = collect(cmp, names)

    # 证据流
    with (root / "evidence.jsonl").open("w", encoding="utf-8") as fh:
        for e in evidence:
            fh.write(e.to_json() + "\n")

    # 判定：分数 + 结论 + 证据引用（只收录本次实际测评的协议）
    assessed = [k for k, _ in cmp.ranking]
    findings = []
    for key in assessed:
        rep = cmp.reports[key]
        for item in rep.all_items():
            refs = [e.id for e in evidence if e.item == item.id]
            findings.append({
                "protocol": key,
                "protocol_name": rep.display_name,
                "item": item.id,
                "name": item.name,
                "score": item.score,
                "spec_score": item.spec_score,
                "basis": item.basis,
                "confidence": round(float(item.confidence), 4),
                "statement": "；".join(item.evidence),
                "evidence_refs": refs,
            })
    (root / "findings.json").write_text(
        json.dumps(findings, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 分数
    scores = {
        "ranking": [{"key": k, "total": t} for k, t in cmp.ranking],
        "protocols": {
            k: {
                "name": r.display_name,
                "total": r.total,
                "spec_total": r.spec_total,
                "confidence": r.confidence,
                "coverage": r.coverage,
                "known_items": r.known_items,
                "dims": {d.id: d.score for d in r.dimensions},
            }
            for k, r in cmp.reports.items()
        },
        "weights": {k: round(v, 6) for k, v in cmp.weights.items()},
    }
    (root / "scores.json").write_text(
        json.dumps(scores, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 样本
    samples_meta = []
    if keep_samples:
        sdir = root / "samples"
        sdir.mkdir(exist_ok=True)
        for p in sample_paths:
            p = Path(p)
            if p.exists():
                shutil.copy2(p, sdir / p.name)
        samples_meta = [
            {"name": p.name, "sha256": _sha256(Path(sdir) / p.name), "size": (sdir / p.name).stat().st_size}
            for p in sample_paths if (sdir / p.name).exists()
        ]
    else:
        samples_meta = [{"name": p.name, "sha256": _sha256(Path(p)), "size": Path(p).stat().st_size}
                        for p in sample_paths if Path(p).exists()]

    manifest = {
        "id": aid,
        "label": label,
        "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "tool_version": __version__,
        "rubric_version": str(config.rubric()["meta"].get("version", "")),
        "procedure_version": "1.0",
        "samples": samples_meta,
        "evidence_count": len(evidence),
        "evidence_digest": hashlib.sha256(
            "".join(e.digest() for e in evidence).encode("utf-8")
        ).hexdigest()[:16],
        "keep_samples": keep_samples,
    }
    (root / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return root


def load(root: Path) -> dict:
    root = Path(root)
    out = {
        "root": str(root),
        "manifest": json.loads((root / "manifest.json").read_text(encoding="utf-8")),
        "scores": json.loads((root / "scores.json").read_text(encoding="utf-8")),
        "findings": json.loads((root / "findings.json").read_text(encoding="utf-8")),
        "evidence": [
            ev.Evidence(**json.loads(line))
            for line in (root / "evidence.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ],
    }
    return out


def verify(root: Path, tolerance: float = 1e-6) -> dict:
    """复现校验：用档案里的样本重跑一遍，比对分数与证据。

    这是"可验证"的落点——不是让人相信，而是让人自己算一遍。
    """
    from . import analyze as analyze_mod

    root = Path(root)
    arc = load(root)
    manifest = arc["manifest"]

    sdir = root / "samples"
    if not sdir.exists() or not any(sdir.iterdir()):
        return {
            "ok": False,
            "root": str(root),
            "reason": "档案未保存样本（keep_samples=false），无法复现；只能验证完整性而不能重算",
            "manifest": manifest,
        }

    paths = sorted(sdir.iterdir())
    cmp = analyze_mod.analyze_paths([str(p) for p in paths])

    # 逐协议比对总分与维度分
    diffs = []
    for key, saved in arc["scores"]["protocols"].items():
        fresh = cmp.reports.get(key)
        if fresh is None:
            diffs.append({"protocol": key, "kind": "missing"})
            continue
        if abs(fresh.total - saved["total"]) > tolerance:
            diffs.append({
                "protocol": key, "kind": "total",
                "saved": saved["total"], "fresh": round(fresh.total, 6),
            })
        for dim in fresh.dimensions:
            old = saved["dims"].get(dim.id)
            new = dim.score
            if old is None and new is None:
                continue
            if old is None or new is None or abs((new or 0) - (old or 0)) > tolerance:
                diffs.append({"protocol": key, "kind": "dim", "dim": dim.id,
                              "saved": old, "fresh": round(new, 4) if new is not None else None})

    # 证据比对
    fresh_ev = collect(cmp, [p.name for p in paths])
    ediff = ev.diff(arc["evidence"], fresh_ev)

    return {
        "ok": not diffs and ediff["identical"],
        "root": str(root),
        "assessment": manifest.get("id"),
        "tool_version": manifest.get("tool_version"),
        "rubric_version": manifest.get("rubric_version"),
        "samples": [s["name"] for s in manifest.get("samples", [])],
        "score_diffs": diffs,
        "evidence_diff": ediff,
    }
