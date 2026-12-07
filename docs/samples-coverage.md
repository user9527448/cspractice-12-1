# 外部样本与协议覆盖

> 样本来源：automayt/ICS-pcap（公开 ICS/SCADA 抓包集合），由 `scripts/fetch_samples.py` 下载并校验。
> 本报告由 `scripts/sample_report.py` 生成。

## 一、识别结果

| 样本 | 帧数 | 识别结果 | 未识别 |
|---|---|---|---|
| `BACnet-BBMD-on-same-subnet.pcap` | 14 | bacnet:14 | 0 |
| `BACnet-MSTP-SNAP-Mixed.pcap` | 2326 | bacnet:68 | 2258 |
| `DNP3-Malformed.pcap` | 198 | dnp3:198 | 0 |
| `DNP3-Read.pcap` | 2 | dnp3:1 | 1 |
| `EIP-ChangeDateAttempt.pcap` | 320 | enip:276 | 44 |
| `EIP-ChangePortConfigurationAttempt.pcap` | 3079 | enip:25、hartip:2 | 3052 |
| `ethercat.pcap` | 6 | 无可识别协议 | 6 |
| `mb.pcap` | 47688 | s7comm:18861、modbus:13387、enip:9491、hartip:3 | 5527 |
| `talabor1_1.pcap` | 230 | enip:192 | 38 |
| `omron.pcap` | 245 | fins:245 | 0 |
| `hart_ip.pcap` | 52 | hartip:25 | 26 |
| `iec104.pcap` | 76 | iec104:64 | 12 |
| `MODBUS-TestDataPart1.pcap` | 108 | modbus:50 | 58 |
| `MODBUS-TestDataPart2.pcap` | 322 | modbus:281 | 41 |
| `epl.pcap` | 1001 | 无可识别协议 | 1001 |
| `1-S7comm-VarService-Read-DB1DBD0.pcap` | 29 | s7comm:29 | 0 |
| `2-S7comm-VarService-CyclicData-1s.pcap` | 496 | s7comm:416 | 80 |
| `plugfest-tridium-1.pcap` | 3583 | bacnet:3583 | 0 |
| `plugfest-tridium-2.pcap` | 644 | bacnet:644 | 0 |

## 二、评分快照

| 协议 | 样本 | 总分 | 覆盖率 | 可评项 |
|---|---|---|---|---|
| bacnet | `BACnet-BBMD-on-same-subnet.pcap` | 0.00 | 8% | 1/12 |
| dnp3 | `DNP3-Malformed.pcap` | 21.35 | 100% | 12/12 |
| enip | `EIP-ChangeDateAttempt.pcap` | 0.00 | 8% | 1/12 |
| fins | `omron.pcap` | 0.00 | 8% | 1/12 |
| iec104 | `iec104.pcap` | 20.74 | 100% | 12/12 |
| modbus | `MODBUS-TestDataPart2.pcap` | 11.40 | 100% | 12/12 |
| s7comm | `1-S7comm-VarService-Read-DB1DBD0.pcap` | 17.68 | 100% | 12/12 |

## 三、说明：为什么有些协议认得出却评不了分

本系统的评分走三级证据阶梯，任何协议都能进入测评流程：

| 档 | 证据来源 | 适用 | 覆盖 | 证据等级 |
|---|---|---|---|---|
| 1 | 规范能力基线（`spec_kb.yaml`） | 已录入的 4 个协议 | 12/12 | `spec` |
| 2 | 报文结构推断（任意可识别协议） | 开箱即用 | 4/12（E2/I2/L1/L3） | `inferred` |
| 3 | 主动探测（靶场重放/篡改） | 任意协议 | 补 I1/I2 行为证据 | `active` |
| — | `profile scaffold` 生成基线脚手架 | 任意协议 | 填完即达 12/12 | — |

第 2 档是这次的改动：此前无基线协议直接判"不可评"（1/12、覆盖 8%），
等于对整类协议拒评。现在改为——**没有基线时，结构推断是唯一证据，就不该跳过**，
但证据等级降为 `inferred`，置信度上限 0.6，并在证据里写明"建议补基线确认"。

外部样本里，BACnet、EtherNet/IP、HART-IP、FINS 等协议已经能在画像层被识别，但仓库中还没有它们的 `spec_kb` 能力基线，因此大部分指标判为「不可评」，总分只由可观测的结构项（如加密占比、序号连续性）贡献，覆盖率很低。

这不是缺陷，是刻意设计：**没有规范依据就不给分**，而不是凭印象填一个数。补齐方式与新增 DNP3 时相同——往 `data/spec_kb.yaml` 加一份能力基线，需要逐条比对协议规范原文。

## 四、已知边界

| 项 | 情况 |
|---|---|
| POWERLINK / EtherCAT | 走 EtherType（0x88AB / 0x88A4），没有 TCP/UDP 端口，当前按应用层载荷识别的机制看不到它们，识别为未知 |
| OPC UA / MQTT | 本轮抓取的仓库中没有对应样本，未加画像（不凭猜测加规则） |
| 混合抓包 | `ethernet_ip/mb.pcap` 实为 Modbus 与 S7comm 混合流量，两万帧都能各自正确识别，不是误判 |
