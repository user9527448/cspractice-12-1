# icsaudit — 工控协议安全性测评工具

面向 Modbus/TCP、S7comm、IEC 60870-5-104 三类工控协议的**安全能力量化测评工具**：
用 4 个维度、12 项指标给协议打分，输出逐项评分依据、多协议横向排名与补偿措施建议。

> 上海电力大学《信息安全综合实践》课程设计 · 第 18 题
> 题目：工控协议安全性测评指标体系与多协议对比

---

## 1. 它解决什么问题

工控协议在设计之初普遍没有考虑安全。但"不安全"是个很粗的判断，实际选型时要回答的是：

- Modbus 和 104 到底差多少？差在哪个维度？
- 协议本身没有加密，部署了 TLS 隧道之后能补偿多少？
- 现场拿到一批抓包，能不能当场量化出结论，而不是凭经验说"都不安全"？

本工具把"安全能力"拆成可观测、可复算的 12 项，给出 0–100 的评分与可追溯的证据链。

---

## 2. 指标体系（4 维 × 12 项）

| 维度 | 权重 | 指标 |
|---|---|---|
| 认证 A | 0.298 | A1 认证机制存在性 / A2 认证强度与抗重放 / A3 认证覆盖面 |
| 加密 E | 0.246 | E1 传输加密可用性 / E2 实际加密会话占比 / E3 密钥与证书管理 |
| 完整性 I | 0.246 | I1 报文级完整性校验 / I2 抗篡改与抗重放 / I3 完整性覆盖范围 |
| 可审计 L | 0.210 | L1 操作主体可追溯 / L2 行为记录结构化程度 / L3 时间与会话基准 |

权重由 AHP 判断矩阵求得，一致性比率 **CR = 0.0225 < 0.1**，通过一致性检验。
完整定义与评分锚点见 [`data/rubric.yaml`](data/rubric.yaml)，三协议规范基线见 [`data/spec_kb.yaml`](data/spec_kb.yaml)。

### 取分规则

每项 0–4 分。

- **设计属性**（7 项，只查规范基线）：A1 A2 E1 E3 I1 I3 L2
- **部署状态**（5 项，由样本实测，可升可降）：A3 E2 I2 L1 L3

两者的区别是有意的：抓包抓不到错误响应，不代表协议没有错误码，所以 L2 不能因样本而扣分；
而 104 是否真的用了时标、Modbus 是否真的套了 TLS，只能看现场——这两类必须分开。

### 合成方式（可手算）

```
维度分 D = 25 × 该维度三项均值        （s ∈ [0,4]，25×4 = 100）
综合分 S = Σ 权重 × 维度分
```

不依赖任何黑箱模型。一支笔一张纸可以把任何一份报告复现出来。

---

## 3. 快速开始（一键部署）

### 3.1 环境要求

| 项 | 要求 |
|---|---|
| Docker | Engine 20.10+ 或 Docker Desktop 4.x（含 compose v2） |
| 端口 | **1793**（学号后四位），可在 `.env` 改 |
| 系统 | Ubuntu 22.04 / Windows 11（WSL2） |

### 3.2 三条命令

```bash
cd icsaudit
cp .env.example .env        # 端口 1793 已预置
bash scripts/install.sh
```

脚本会依次做四件事：检查 Docker / 生成 `.env` / `docker compose up -d --build` / 等健康检查通过，
最后打印访问地址。预期输出末行：

```
安装完成。浏览器打开： http://127.0.0.1:1793
接口文档：        http://127.0.0.1:1793/docs
```

### 3.3 手动部署（等价）

```bash
cp .env.example .env
docker compose up -d --build
docker compose ps            # 观察 STATUS 变为 healthy
```

### 3.4 验证

```bash
curl http://127.0.0.1:1793/api/v1/health
# {"status":"ok","version":"1.1.0","python":"3.12.x","protocols":["modbus","s7comm","iec104"]}
```

浏览器打开 `http://127.0.0.1:1793`，点「载入内置三协议样本」，应直接看到排名表与雷达图。

### 3.5 卸载

```bash
docker compose down          # 停止并删除容器
docker rmi icsaudit:1.0.0    # 删除镜像
```

---

## 4. 页面与接口

### 4.1 页面入口

| 路径 | 作用 |
|---|---|
| `/` | **快速评测**：拖入 pcap/pcapng/csv/hex，或一键载入内置样本，直接出排名 |
| `/chain` | **攻击链路**：16 条用例的六段因果链 + ATT&CK for ICS 覆盖度 |
| `/range3d` | **场景靶场**：三维工艺演示（`?auto=ATK-01` 直接播放）+ 三协议攻击矩阵（`?matrix=<proto>`） |
| `/projects` | 项目历史与基线对比 |
| `/frame` | **单帧速判**：粘贴一帧十六进制报文，识别协议 + 解析字段 |
| `/system` | 系统信息：版本、Python 版本、权重与 CR、12 项全表、已知局限 |
| `/docs` | 交互式接口文档（Swagger UI） |

报告页 `/report/{id}` 支持导出 **HTML / JSON / XLSX**，HTML 为自包含单文件（含图表，断网可看）。

### 4.2 REST API

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/v1/health` | 状态、版本、Python 版本、支持的协议 |
| GET | `/api/v1/rubric` | 12 项定义、锚点、权重与 AHP 一致性 |
| POST | `/api/v1/analyze` | multipart 上传样本，返回完整评分 JSON 与 `report_id` |
| POST | `/api/v1/frame/parse` | 单帧解析，body: `{"hex": "68 04 07 ..."}` |
| GET | `/api/v1/reports/{id}` | 取已生成报告的 JSON |
| GET | `/api/v1/reports/{id}/export?fmt=json\|html\|xlsx` | 导出 |
| GET | `/api/v1/reports/{id}/archive` | 下载档案包（zip，可复现） |
| GET | `/api/v1/range/timeline?protocol=&attack=` | 靶场时间线（正常流程 + 攻击后帧） |

交互式文档：`http://127.0.0.1:1793/docs`；完整参数与错误码见 [docs/api.md](docs/api.md)。

### 4.3 错误码

| 码 | 触发条件 | 响应体 |
|---|---|---|
| 400 | 未选择文件、上传超限（默认 50 MB）、`fmt` 取值非法、`hex` 字段缺失 | `{"detail": "..."}` |
| 404 | 报告号不存在或已被淘汰（内存只保留最近 20 份） | `{"detail": "报告 xxx 不存在或已过期"}` |
| 422 | 样本无法解析、十六进制内容非法 | `{"detail": "解析失败：..."}` |
| 405 | 对只读路由发了 POST（跟随 303 时常见） | `{"detail": "Method Not Allowed"}` |
| 413 | 上传文件超过 `MAX_UPLOAD_MB` | `{"detail": "..."}` |
| 415 | 上传了非 pcap/pcapng/csv/hex 的文件 | `{"detail": "..."}` |
| 500 | 未预期异常 | FastAPI 默认体 |

页面表单遇到 400/422 不会白屏，会带着可读错误信息回到上传页。

---

## 5. 不装 Docker 也能用

### 5.1 本地启动 Web

```bash
# Windows
powershell -ExecutionPolicy Bypass -File scripts\run_local.ps1

# Linux / WSL
python -m venv .venv && source .venv/bin/activate
pip install -e .
python -m uvicorn icsaudit.api:app --host 127.0.0.1 --port 1793
```

### 5.2 纯命令行（最轻，无 Web）

```bash
pip install -e .
python -m icsaudit analyze samples/*.pcap -o out/report
cat out/report/report.txt
```

### 5.3 断网离线包

```bash
powershell -File scripts\docker_save.ps1     # 生成 dist/icsaudit-1.0.0.tar
# 目标机器：
docker load -i icsaudit-1.0.0.tar
docker compose up -d
```

---

## 6. 命令行用法

```bash
# 多份样本一起评测并排名
python -m icsaudit analyze samples/modbus_normal.pcap \
                           samples/s7comm_normal.pcap \
                           samples/iec104_normal.pcap

# 写文件（report.json + report.txt）
python -m icsaudit analyze samples/*.pcap -o out/report

# 打印 12 项指标全表与锚点
python -m icsaudit rubric

# 单帧十六进制速判
python -m icsaudit frame "00 01 00 00 00 06 01 03 00 00 00 0A"
```

### 支持的输入格式

| 格式 | 说明 |
|---|---|
| `.pcap` | 标准抓包，最常见 |
| `.pcapng` | Wireshark 默认保存格式 |
| `.txt` / `.hex` | 纯十六进制文本，每行一帧；支持 `时间,源,目的,载荷` 前缀 |
| `.csv` | 字段表，自动识别 `time/src/dst/payload` 列名（中英文均可） |

协议识别用**端口 + 深度特征双判据**，把 Modbus 跑在 2404 端口也能认出来。

---

## 7. 目录结构

```
icsaudit/
├─ data/                 评分规则（YAML 外置，改阈值不改代码）
│  ├─ rubric.yaml        4 维 12 项定义与锚点
│  ├─ spec_kb.yaml       三协议规范基线（带出处）
│  ├─ ahp.yaml           AHP 判断矩阵与 RI 表
│  └─ compensations.yaml 8 条补偿措施 + 3 组组合
├─ icsaudit/
│  ├─ core/              内核：适配 · 识别 · 解析 · 特征 · 判定 · 合成 · 建议
│  ├─ web/               模板与 SVG 图表
│  ├─ api.py             FastAPI：页面 + REST
│  ├─ cli.py             命令行入口
│  └─ config.py          配置与数据装载（支持环境变量重定位）
├─ samples/              三协议样本集（合成，结构忠实）
├─ scripts/              样本生成、一键安装、本地启动、离线打包、冒烟脚本
├─ tests/                单元测试 + Web 端到端测试
├─ Dockerfile · docker-compose.yml
└─ .github/workflows/ci.yml
```

---

## 8. 开发

```bash
pip install -e ".[dev]"
pytest -q            # 单元 + 端到端，行覆盖率 89%
ruff check .         # 静态检查
python scripts/smoke_web.py   # 32 项 Web 冒烟检查
```

---

## 9. 已知局限

1. **样本为合成流量**：字段布局、长度字段、序号语义按规范构造，但不是真实设备抓包。
   合成样本能验证解析与判定逻辑自洽，不能替代真实抓包对协议实现的覆盖，尚未与公开真实 pcap 交叉验证。
2. **被动分析**：不做主动发包探测，`I2 抗重放` 依据报文序号的连续性与确认行为静态推断。
3. **协议覆盖**：仅 Modbus/TCP、S7comm、IEC 60870-5-104；S7comm-plus、Modbus RTU over TCP 未覆盖。
4. **规范基线待复核**：`spec_kb.yaml` 中标 `verify: true` 的条目尚未比对规范原文。
5. **结果存内存**：只保留最近 20 份报告，重启容器即清空，不落盘。

---

## 10. 常见问题

**Q：`docker compose up` 卡在拉取 `python:3.12-slim` 超时？**
部分网络环境无法直连 docker.io。两个办法：

```bash
# 办法一：用镜像加速源
docker pull docker.m.daocloud.io/library/python:3.12-slim
docker tag  docker.m.daocloud.io/library/python:3.12-slim python:3.12-slim
docker compose up -d --build

# 办法二：用离线包
docker load -i dist/icsaudit-1.0.0.tar
docker compose up -d
```

**Q：端口 1793 被占用？**
改 `.env` 里的 `APP_PORT`，然后 `docker compose up -d`。

**Q：报告页打不开 / 提示报告过期？**
内存只留最近 20 份，重新上传一次即可。

**Q：能分析真实抓包吗？**
可以，支持任意 pcap/pcapng。但注意第 9 节第 1 条局限：本项目的验证样本是合成的。

---

## 11. 文档索引

| 文档 | 内容 |
|---|---|
| [docs/user-manual.md](docs/user-manual.md) | 用户手册（安装、界面、四个典型任务、FAQ），含 6 张界面图 |
| [docs/design.md](docs/design.md) | 设计说明书（九项技术取舍与代价） |
| [docs/module-design.md](docs/module-design.md) | 模块职责、依赖方向、需求对应 |
| [docs/api.md](docs/api.md) | 接口与错误码全表 |
| [docs/deploy-ubuntu.md](docs/deploy-ubuntu.md) | Ubuntu 22.04 部署与十项验收清单 |
| [docs/benchmark.md](docs/benchmark.md) | 延迟/吞吐/内存基准 |
| [docs/secret-scan.md](docs/secret-scan.md) | 配置与密钥扫描记录（P2） |
| [docs/team/ledger.md](docs/team/ledger.md) | 模型使用台账 |
| [docs/team/errors.md](docs/team/errors.md) | 人工纠错报告（12 例） |
| [docs/team/decisions.md](docs/team/decisions.md) | 选型对比 |
| [docs/backlog.md](docs/backlog.md) | 未完成工作、责任人与排期 |
| [docs/课程设计报告.docx](docs/课程设计报告.docx) | 课程设计报告（49 页） |
| [docs/用户手册.docx](docs/用户手册.docx) | 用户手册 Word 版 |

## 12. 打包提交物

任务书要求提交两个文件：设计报告（word）+ 其余材料的 zip。

```bash
python scripts/package.py --sid <学号> --name <姓名>
# 可选：把演示视频一并打进去
python scripts/package.py --sid <学号> --name <姓名> --with-video dist/演示.mp4
```

输出 `dist/<学号><姓名> 工控协议安全性测评指标体系与多协议对比.zip`，
内含源码、测试、数据、样本、脚本、全部文档与用户手册 Word 版；课程设计报告 docx 单独提交。
