"""从渲染后的报告页抽取关键文本，用于人工核对排版与文案。"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient  # noqa: E402

from icsaudit.api import app  # noqa: E402


def strip(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html)).strip()


c = TestClient(app)
r = c.post("/analyze", data={"preset": "1"}, follow_redirects=False)
rid = r.headers["location"].rsplit("/", 1)[-1]
html = c.get(f"/report/{rid}").text

print("=== 结论区 ===")
print(strip(re.search(r'(?s)<div class="hero">.*?</div>\s*</div>', html).group(0))[:520])

print("\n=== 关键发现 ===")
for m in re.findall(r'(?s)<div class="finding">(.*?)</div>', html):
    print(" -", strip(m))

print("\n=== 前 3 项问答卡 ===")
cards = re.findall(r'(?s)<div class="q">(.*?)</details>', html)
for c_ in cards[:3]:
    head = re.search(r'(?s)<div class="q-head">(.*?)</div>', c_).group(1)
    print("Q:", strip(head))
    for row in re.findall(r'(?s)<div class="q-row[^"]*">(.*?)</div>\s*</div>', c_):
        print("   ", strip(row))

print(f"\n总卡片数: {len(cards)}")
