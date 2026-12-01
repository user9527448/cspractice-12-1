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

权重由 AHP 判断矩阵求得，一致性比率 CR = 0.0225 < 0.1。完整定义与评分锚点见
[`data/rubric.yaml`](data/rubric.yaml)，三协议规范基线见 [`data/spec_kb.yaml`](data/spec_kb.yaml)。

**取分规则**：每项 0–4 分。

- **设计属性**（7 项）只查规范基线：A1 A2 E1 E3 I1 I3 L2
- **部署状态**（5 项）由样本实测，可升可降：A3 E2 I2 L1 L3

样本的作用是修正"规范允许、但现场没启用"的落差，也能识别"协议原生没有、但部署加了补偿"的现状。

**合成方式**（可手算，不依赖黑箱）：

```
维度分 D = 25 × 该维度三项均值
综合分 S = Σ 权重 × 维度分
```

---

## 3. 环境要求

| 项 | 版本 | 说明 |
|---|---|---|
| Python | 3.12.x（实测 3.12.14） | 3.11 亦可运行 |
| 操作系统 | Windows 10/11、Ubuntu 22.04 | 跨平台 |

依赖见 [`pyproject.toml`](pyproject.toml)，全部锁定版本。

---

## 4. 安装

### 4.1 开发模式（带测试依赖）

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / WSL
source .venv/bin/activate

pip install -e ".[dev]"
```

### 4.2 运行模式（仅运行依赖）

```bash
pip install -e .
```

---

## 5. 使用

### 5.1 命令行评分

```bash
# 对多份样本一起评测并排名
python -m icsaudit analyze samples/modbus_normal.pcap \
                           samples/s7comm_normal.pcap \
                           samples/iec104_normal.pcap

# 输出 JSON 与文本报告
python -m icsaudit analyze samples/*.pcap -o out/report

# 打印 12 项指标全表与锚点
python -m icsaudit rubric

# 单帧十六进制速判（现场只有几帧裸报文时用）
python -m icsaudit frame "00 01 00 00 00 06 01 03 00 00 00 0A"
```

### 5.2 支持的输入格式

| 格式 | 说明 |
|---|---|
| `.pcap` | 标准抓包，最常见 |
| `.pcapng` | Wireshark 默认保存格式 |
| `.txt` / `.hex` | 纯十六进制文本，每行一帧；支持 `时间,源,目的,载荷` 前缀 |
| `.csv` | 字段表，自动识别 `time/src/dst/payload` 列名 |

---

## 6. 目录结构

```
icsaudit/
├─ data/                评分规则（YAML 外置，改阈值不改代码）
│  ├─ rubric.yaml       4 维 12 项定义与锚点
│  ├─ spec_kb.yaml      三协议规范能力基线（带出处）
│  ├─ ahp.yaml          AHP 判断矩阵
│  └─ compensations.yaml 补偿措施库
├─ icsaudit/
│  ├─ core/             内核：适配 · 识别 · 解析 · 特征 · 判定 · 合成
│  ├─ config.py         配置与数据装载
│  └─ cli.py            命令行入口
├─ samples/             三协议样本集（合成，结构忠实）
├─ scripts/             样本生成器
└─ tests/               单元测试
```

---

## 7. 开发

```bash
pytest -q            # 单元测试（含覆盖率）
ruff check .         # 静态检查
```

---

## 8. 已知局限

1. **样本为合成流量**：字段布局、长度字段、序号语义按规范构造，但不是真实设备抓包。
   合成样本能验证解析与判定逻辑自洽，不能替代真实抓包对协议实现的覆盖。
2. **被动分析**：不做主动发包探测，`I2 抗重放` 依据报文序号的连续性与确认行为静态推断。
3. **协议覆盖**：仅 Modbus/TCP、S7comm、IEC 60870-5-104；S7comm-plus、Modbus RTU over TCP 未覆盖。
4. **规范基线待逐条复核**：`spec_kb.yaml` 中标 `verify: true` 的条目尚未比对规范原文。

---

## 9. 路线图

- [x] 指标体系与评分引擎
- [x] 三协议解析与特征抽取
- [x] 命令行评分与排名
- [ ] Web 界面（上传 · 速判台 · 评分 · 对比 · 导出）
- [ ] REST API
- [ ] Docker Compose 一键部署
- [ ] HTML / PDF / XLSX 报告导出
- [ ] 补偿措施回算页
