"""验证 wheel 安装后的运行时（模拟容器里的 pip install . 场景）。"""

import os
import sys

os.environ.setdefault("ICSAUDIT_DATA_DIR", os.path.join(os.path.dirname(__file__), "..", "data"))
os.environ.setdefault("ICSAUDIT_SAMPLES_DIR", os.path.join(os.path.dirname(__file__), "..", "samples"))

from fastapi.testclient import TestClient  # noqa: E402

from icsaudit.api import app  # noqa: E402

c = TestClient(app)
fails = []


def check(name, cond):
    print(("  OK   " if cond else "  FAIL ") + name)
    if not cond:
        fails.append(name)


r = c.get("/")
check("首页 200", r.status_code == 200)
check("模板渲染", "拖到这里" in r.text)

r = c.post("/analyze", data={"preset": "1"}, follow_redirects=False)
check("内置样本评测", r.status_code == 303)
rid = r.headers["location"].rsplit("/", 1)[-1]

r = c.get(f"/report/{rid}")
check("报告页", r.status_code == 200 and "IEC 60870" in r.text and "排名总览" in r.text)

r = c.get("/system")
check("系统页", r.status_code == 200)

r = c.get(f"/api/v1/reports/{rid}/export?fmt=xlsx")
check("XLSX 导出", r.status_code == 200 and len(r.content) > 5000)

r = c.get("/api/v1/health")
check("health", r.status_code == 200)

if fails:
    print(f"\nFAILED {len(fails)}: {fails}")
    sys.exit(1)
print("\nwheel 安装后运行时正常")
