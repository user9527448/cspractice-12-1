import re
import sys
from pathlib import Path

# 允许直接从仓库根目录运行：python scripts/smoke_web.py
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient  # noqa: E402

from icsaudit.api import app  # noqa: E402

c = TestClient(app)
fails = []


def check(name, cond, extra=""):
    print(("  OK   " if cond else "  FAIL ") + name + (f"  {extra}" if extra and not cond else ""))
    if not cond:
        fails.append(name)


print("[1] 首页")
r = c.get("/")
check("GET / 200", r.status_code == 200)
check("含上传引导", "拖到这里" in r.text)
check("含内置样本按钮", "载入内置三协议样本" in r.text)
check("含双入口导航", "单帧速判" in r.text and "快速评测" in r.text)

print("[2] 内置样本一键评测")
r = c.post("/analyze", data={"preset": "1"}, follow_redirects=False)
check("POST /analyze 303", r.status_code == 303, str(r.status_code))
loc = r.headers.get("location", "")
rid = loc.rsplit("/", 1)[-1]
check("重定向带报告号", bool(re.fullmatch(r"[0-9a-f]{12}", rid)), loc)

print("[3] 报告页")
r = c.get(f"/report/{rid}")
check("GET /report 200", r.status_code == 200)
check("含排名表", "排名总览" in r.text)
check("含三协议名", all(n in r.text for n in ("IEC 60870-5-104", "S7comm", "Modbus/TCP")))
check("含雷达图", "<polygon" in r.text)
check("含稳健性", "Kendall" in r.text)
check("含补偿建议", "补偿措施与回算" in r.text)
check("含证据链依据标记", "实测" in r.text and "规范" in r.text)

print("[4] 单帧速判")
r = c.get("/frame")
check("GET /frame 200", r.status_code == 200)
r = c.post("/frame", data={"payload": "00 01 00 00 00 06 01 03 00 00 00 0A"})
check("POST /frame 200", r.status_code == 200)
check("识别为 modbus", "modbus" in r.text.lower())
check("解析出功能码", "fc" in r.text)
r = c.post("/frame", data={"payload": "zzzz"})
check("非法输入有提示", "无法解析" in r.text or "失败" in r.text)

print("[5] 系统信息")
r = c.get("/system")
check("GET /system 200", r.status_code == 200)
check("含权重与CR", "CR" in r.text)
check("含12项全表", all(x in r.text for x in ("A1", "E1", "I1", "L3")))
check("含局限声明", "已知局限" in r.text)

print("[6] API")
r = c.get("/api/v1/health")
check("health 200", r.status_code == 200 and r.json()["status"] == "ok")
r = c.get("/api/v1/rubric")
check("rubric 12 项", len(sum((d["items"] for d in r.json()["dimensions"]), [])) == 12)
r = c.post("/api/v1/frame/parse", json={"hex": "68 04 07 00 00 00"})
check("frame/parse U 帧", r.json()["fields"]["u_name"] == "STARTDT act")
r = c.get(f"/api/v1/reports/{rid}")
check("report JSON", r.status_code == 200 and len(r.json()["ranking"]) == 3)

print("[7] 导出")
for fmt, magic in (("json", b"{"), ("html", b"<!DOCTYPE"), ("xlsx", b"PK")):
    r = c.get(f"/api/v1/reports/{rid}/export?fmt={fmt}")
    ok = r.status_code == 200 and r.content[:1].startswith(magic[:1]) and len(r.content) > 500
    check(f"export {fmt} ({len(r.content)}B)", ok)

print("[8] 错误处理")
r = c.get("/report/deadbeef0000")
check("404 报告", r.status_code == 404)

print("[9] 上传真实 pcap")
p = Path("samples/modbus_anomaly.pcap")
with p.open("rb") as fh:
    r = c.post("/analyze", files=[("files", (p.name, fh, "application/octet-stream"))],
               follow_redirects=False)
check("上传 303", r.status_code == 303, str(r.status_code))

print()
if fails:
    print(f"FAILED: {len(fails)} -> {fails}")
    sys.exit(1)
print("全部通过")
