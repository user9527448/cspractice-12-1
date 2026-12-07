"""从公开仓库抓取多协议工控抓包样本，用于扩大测评样本面。

来源：automayt/ICS-pcap（公开的 ICS/SCADA 抓包集合，按协议分目录）。
仓库用 Git LFS 存 pcap，raw 链接会拿到 129 字节的指针文件，
必须走 media.githubusercontent.com 才能取到真实内容——脚本会校验魔数，
不合法的一律丢弃，绝不把指针文件当样本。

用法：
  python scripts/fetch_samples.py                  # 抓默认协议集
  python scripts/fetch_samples.py --per 1          # 每协议只抓 1 份
  python scripts/fetch_samples.py --only DNP3,OPCUA
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "samples" / "external"

REPO = "automayt/ICS-pcap"
BRANCH = "master"
ROOT_API = f"https://api.github.com/repos/{REPO}/git/trees/{BRANCH}"
SUBTREE_API = "https://api.github.com/repos/{repo}/git/trees/{sha}?recursive=1"
MEDIA = f"https://media.githubusercontent.com/media/{REPO}/{BRANCH}/"

# 想覆盖的协议目录（仓库顶层目录名）
# 仓库里的实际目录名（含空格与括号，按原样使用）
DEFAULT_PROTOCOLS = [
    # 与预置画像重合的四种
    "MODBUS", "S7", "IEC 60870", "DNP3",
    # 预置之外、用于验证"体系不限协议"的其它协议
    "BACNET", "ETHERNET_IP", "EIP", "HART IP",
    "FINS (OMRON)", "GE-SRTP", "CODESYS", "TRIDIUM",
    "POWERLINK", "PROCONOS", "ETHERCAT",
]

PCAP_EXT = (".pcap", ".pcapng")
MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a", b"\x4d\x3c\xb2\xa1")


def _get_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "icsaudit-sample-fetch"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def list_protocol_trees(protocols: list[str]) -> dict[str, list[dict]]:
    """先取根树找到协议目录的 sha，再逐个取该目录的递归树。

    不用一次性递归整库：整库树过大时 GitHub 会截断（truncated=true），
    截断后拿不到深层的文件，会误判成"没有样本"。
    """
    root = _get_json(ROOT_API)
    by_name = {n["path"]: n for n in root.get("tree", []) if n.get("type") == "tree"}
    out: dict[str, list[dict]] = {}
    for proto in protocols:
        node = by_name.get(proto)
        if node is None:
            print(f"  [跳过] 仓库里没有目录 {proto}")
            continue
        tree = _get_json(SUBTREE_API.format(repo=REPO, sha=node["sha"]))
        files = [n for n in tree.get("tree", []) if n.get("type") == "blob"]
        out[proto] = files
        print(f"  [{proto}] 子目录内 {len(files)} 个文件")
    return out


def pick(trees: dict[str, list[dict]], per: int) -> list[dict]:
    """按协议目录挑样本。

    注意：仓库用 LFS，树里记录的大小是**指针文件**的大小（约 130 字节），
    不是真实 pcap 大小，所以这里不能按大小筛，只能按路径深浅与文件名挑，
    真实大小留到下载后校验。
    """
    chosen: list[dict] = []
    for proto, files in trees.items():
        cands = []
        for node in files:
            path = node["path"]
            if not path.lower().endswith(PCAP_EXT):
                continue
            depth = path.count("/")
            name_hit = 1 if proto.lower() in path.lower() else 0
            # 子树 API 的 path 是相对该目录的，必须补回协议目录前缀
            cands.append({"path": f"{proto}/{path}", "sha": node["sha"],
                          "size_hint": node.get("size") or 0,
                          "score": (depth, -name_hit, path)})
        cands.sort(key=lambda x: x["score"])
        if not cands:
            print(f"  [无样本] {proto}")
            continue
        chosen.extend(dict(x, protocol=proto) for x in cands[:per])
    return chosen


def download(item: dict, dest_dir: Path) -> dict | None:
    url = MEDIA + urllib.parse.quote(item["path"])
    name = re.sub(r"[^\w.\-]+", "_", Path(item["path"]).name)
    dest = dest_dir / name
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "icsaudit-sample-fetch"})
        with urllib.request.urlopen(req, timeout=120) as r:
            data = r.read()
    except Exception as exc:  # noqa: BLE001
        print(f"   下载失败 {name}: {exc}")
        return None

    if data[:4] not in MAGICS:
        print(f"   丢弃 {name}: 不是合法 pcap（{len(data)} 字节，魔数 {data[:4].hex()}）")
        return None
    if len(data) > 8 * 1024 * 1024:
        print(f"   丢弃 {name}: 超过 8 MB（{len(data) // 1024} KB），避免仓库膨胀")
        return None

    dest.write_bytes(data)
    return {
        "protocol": item["protocol"],
        "file": dest.name,
        "source": f"https://github.com/{REPO}/blob/{BRANCH}/{item['path']}",
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per", type=int, default=2, help="每个协议抓几份")
    ap.add_argument("--only", default="", help="逗号分隔的协议目录名")
    args = ap.parse_args()

    protocols = [p.strip() for p in args.only.split(",") if p.strip()] or DEFAULT_PROTOCOLS
    print(f"目标协议 {len(protocols)} 个，每协议最多 {args.per} 份")

    print("读取各协议目录…")
    trees = list_protocol_trees(protocols)
    chosen = pick(trees, args.per)
    if not chosen:
        print("没有符合条件的样本")
        return 1

    OUT.mkdir(parents=True, exist_ok=True)
    got: list[dict] = []
    by_proto: dict[str, int] = {}
    for item in chosen:
        proto = item["protocol"]
        d = OUT / proto.lower()
        d.mkdir(parents=True, exist_ok=True)
        hint = item.get("size_hint") or 0
        tag = "（LFS 指针）" if hint < 200 else f"({hint // 1024} KB)"
        print(f"  [{proto}] {Path(item['path']).name} {tag}")
        rec = download(item, d)
        if rec:
            got.append(rec)
            by_proto[proto] = by_proto.get(proto, 0) + 1

    manifest = {
        "fetched_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "source": f"https://github.com/{REPO}",
        "note": "仓库用 Git LFS，经 media.githubusercontent.com 取真实内容并校验 pcap 魔数",
        "protocols": by_proto,
        "files": got,
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                                       encoding="utf-8")

    lines = ["# 外部样本清单", "",
             f"> 来源：[{REPO}](https://github.com/{REPO})（公开 ICS/SCADA 抓包集合）",
             f"> 抓取时间：{manifest['fetched_at']}　共 {len(got)} 份", "",
             "仓库用 Git LFS 存放 pcap，raw 链接只能拿到 129 字节的指针文件。",
             "本脚本经 media.githubusercontent.com 取真实内容，并校验 pcap 魔数后才保存，",
             "丢弃一切指针文件与空抓包。", "",
             "| 协议 | 文件 | 大小 | SHA256 前 16 位 | 来源 |",
             "|---|---|---|---|---|"]
    for r in got:
        lines.append(f"| {r['protocol']} | `{r['file']}` | {r['size'] // 1024} KB | "
                     f"`{r['sha256'][:16]}` | [link]({r['source']}) |")
    lines.append("")
    (OUT / "MANIFEST.md").write_text("\n".join(lines), encoding="utf-8")

    print(f"\n共保存 {len(got)} 份，覆盖 {len(by_proto)} 个协议：{', '.join(by_proto)}")
    print(f"清单：{OUT / 'MANIFEST.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
