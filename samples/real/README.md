# 真实样本来源与用途

本目录的 pcap **不是**合成流量，用于回测解析器与特征抽取的真实性。

来源：[automayt/ICS-pcap](https://github.com/automayt/ICS-pcap)（公开工控抓包集合，通过 Git LFS 托管）。
下载走 LFS media 通道，不经 `raw.githubusercontent.com`（后者只返回 128 字节的 LFS 指针）。

| 文件 | 大小 | SHA256 前 16 位 | 内容 |
|---|---|---|---|
| `modbus_real.pcap` | 8337 B | `9e055a2d15a8e447` | Modbus/TCP 轮询，102 帧 |
| `modbus_td1.pcap` | 10181 B | `94942b3d01481071` | Modbus 测试数据（Digital Bond 数据集），108 帧 |
| `iec104_real.pcap` | 10135 B | `a78aa971adc51e54` | IEC 60870-5-104 实际通信，76 帧 |
| `s7_read.pcap` | 3469 B | `0e9583b7e3d9df9f` | S7comm VarService 读 DB1.DBD0，28 帧 |
| `s7_download.pcap` | 9523 B | `48725bd1af7b7788` | S7comm 下载 DB1 块（含写操作），84 帧 |
| `s7_download_password.pcap` | 7612 B | `5aaed04c0d443c2e` | S7comm 带口令请求的下载，79 帧 |
| `s7_plc_status.pcap` | 25112 B | `e71f81b471bd67da` | S7comm 读 PLC 状态（大量 SZL 查询），235 帧 |

## 为什么需要这些样本

`../../samples/` 下的合成样本是"自己出题自己考"：解析器与样本由同一套理解生成，
逻辑再自洽也证明不了能处理真实实现。真实抓包至少能暴露三类问题：

1. **测量错误**：把多个并发会话的序号混在一起算连续性（已修，见下）
2. **语义误判**：把 S7 的只读 userdata 当成写操作（已修）
3. **覆盖缺口**：TCP 分段导致单帧无法独立解析（未修，见下）

## 回测发现的问题

### 已修复

| # | 问题 | 现象 | 修正 |
|---|---|---|---|
| 1 | 序号连续性按全局计算 | 真实 104 抓包算出 64.1%，把 I2 从 2 分误判为 1 分 | 改为按单向五元组分流后加权 |
| 2 | S7 userdata 一律判为写操作 | `s7_plc_status` 中 142 帧只读查询被计为写操作 | 解析 group/subfunc，只读子功能不计入 |

### 未修复（已知局限）

| # | 问题 | 量化影响 |
|---|---|---|
| 3 | 不做 TCP 流重组 | 单帧解析率：Modbus 100% / 104 84% / S7 93%，但 `modbus_td1` 仅 44%、`s7_download_password` 仅 59% |
| 4 | S7 userdata 子功能语义未逐条核实 | 设置时间等修改类操作未被计入写操作（偏保守） |
| 5 | S7 口令机制尚未解析 | `s7_download_password` 中的口令交互未被识别，A1/A2 仍按规范基线判定 |

## 复现

```bash
python -m icsaudit.cli analyze samples/real/*.pcap -o out/real
```

预期：IEC 104 > S7comm > Modbus，与合成样本结论一致。
