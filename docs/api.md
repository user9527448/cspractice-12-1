# 接口文档

> icsaudit v1.1.0 · 基础地址 `http://127.0.0.1:1793`
> 在线交互式文档：`/docs`（Swagger UI）、`/redoc`

---

## 1. 通用约定

| 项 | 约定 |
|---|---|
| 传输 | HTTP/1.1，UTF-8 |
| 认证 | 无（单机部署，不对外暴露）。如需对外，请置于反向代理之后 |
| 请求体 | `application/json`；上传类为 `multipart/form-data` |
| 响应体 | `application/json`，除导出类接口 |
| 时间 | ISO 8601，带时区偏移 |
| 幂等 | 所有 `GET` 幂等；`POST /api/v1/analyze` 非幂等（每次生成新报告号） |

---

## 2. 错误码

所有错误返回统一结构：

```json
{"detail": "人类可读的错误说明"}
```

| HTTP | 含义 | 触发条件 | 处理建议 |
|---|---|---|---|
| 400 | 请求参数不合法 | 缺少必填字段；`protocol` 不在允许集合；`fmt` 不受支持 | 检查参数名与取值 |
| 404 | 资源不存在 | 报告号不存在或已过期（内存仅保留最近 20 份）；档案不存在；页面路由拼错 | 重新发起评测；档案从 `var/archives` 取 |
| 405 | 方法不允许 | 对只读路由发了 `POST`（常见于跟随重定向时保留 POST） | 改用 `GET` |
| 413 | 请求体过大 | 上传文件超过 `MAX_UPLOAD_MB`（默认 50 MB） | 拆分样本或调大该配置 |
| 415 | 类型不支持 | 上传了非 pcap/pcapng/csv/hex 的文件 | 转换格式后重试 |
| 422 | 内容无法解析 | 文件头损坏、空文件、十六进制格式错误、pcap 版本不支持 | 用 Wireshark 重新导出；检查 hex 每行是否为合法字节 |
| 500 | 内部错误 | 解析器异常、数据库损坏、档案写入失败 | 查看容器日志 `docker compose logs --tail 50` |

**降级行为**：数据库或档案写入失败时，评测主流程仍会完成并返回报告，
只在响应中带上 `db_error` / `archive_error` 字段说明哪一步降级了。

---

## 3. 接口清单

### 3.1 健康检查

```
GET /api/v1/health
```

响应：

```json
{"status": "ok", "version": "1.1.0", "python": "3.12.16",
 "protocols": ["modbus", "s7comm", "iec104", "dnp3"]}
```

用途：`HEALTHCHECK` 与部署验收脚本的判断依据。

---

### 3.2 指标与规程全表

```
GET /api/v1/rubric
```

响应含四个维度、12 项指标定义、五档锚点、AHP 权重、CR 值与规程字段。

| 字段 | 说明 |
|---|---|
| `dimensions` | 维度列表（id、名称、权重） |
| `items` | 12 项（id、维度、名称、锚点、是否可观测、规则名） |
| `weights` / `cr` | 权重与一致性比率 |

错误：无。

---

### 3.3 提交评测

```
POST /api/v1/analyze
Content-Type: multipart/form-data
```

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `files` | file[] | 二选一 | 一个或多个样本文件 |
| `preset` | string | 二选一 | 内置样本集：`1` = 三协议各一份 |
| `project_id` | string | 否 | 归属项目，用于与上次基线对比 |

响应：完整评分 JSON（`ranking`、`reports`、`weights`、`robustness`、`coverage`）。

| 错误 | 条件 |
|---|---|
| 400 | 既无 `files` 也无 `preset`；文件全部无法解析 |
| 413 | 单个文件超过上限 |
| 422 | 样本内无任何可识别协议 |

示例：

```bash
curl -X POST http://127.0.0.1:1793/api/v1/analyze \
     -F "files=@samples/real/modbus_real.pcap" \
     -F "files=@samples/real/iec104_real.pcap"
```

---

### 3.4 单帧解析

```
POST /api/v1/frame/parse
Content-Type: application/json
```

```json
{"hex": "00 01 00 00 00 06 01 03 00 00 00 0A"}
```

响应：识别出的协议、置信度、字段表、命中的签名。

| 错误 | 条件 |
|---|---|
| 400 | `hex` 缺失或不是合法字节序列 |
| 422 | 长度不足 6 字节 / 无法识别任何协议 |

---

### 3.5 报告查询与导出

```
GET /api/v1/reports/{rid}
GET /api/v1/reports/{rid}/export?fmt=html|json|xlsx
GET /api/v1/reports/{rid}/archive
```

| 参数 | 取值 | 说明 |
|---|---|---|
| `fmt` | `html` / `json` / `xlsx` | 导出格式；`archive` 恒为 zip |

| 错误 | 条件 |
|---|---|
| 404 | 报告号不存在或已被挤出（仅保留最近 20 份） |
| 400 | `fmt` 不在允许集合 |

`archive` 返回 `application/zip`，文件名形如 `ASM-20261207-143000.zip`。

---

### 3.6 靶场时间线

```
GET /api/v1/range/timeline?protocol=modbus&attack=ATK-01
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `protocol` | 是 | `modbus` / `iec104` / `s7comm` |
| `attack` | 否 | 用例编号；留空则只返回正常流程 |

响应：

```json
{"protocol": "modbus", "normal": [...], "attack": [...],
 "attack_name": "未授权停泵", "detail": "写 pump1=0 被接受…",
 "alarms": ["AL-HIGH"]}
```

每帧含 `level / flow / pump1 / pump2 / valve_in / alarms`。

| 错误 | 条件 |
|---|---|
| 400 | `protocol` 不在允许集合 |
| 500 | 从站启动失败或端口被占用 |

---

## 4. 页面路由

| 路径 | 说明 |
|---|---|
| `/` | 快速评测 |
| `/projects`、`/projects/{id}` | 项目列表与项目详情（含基线对比） |
| `/report/{rid}` | 测评报告页 |
| `/verify/{aid}` | 复现校验页 |
| `/chain` | 攻击链路与覆盖度 |
| `/range3d` | 场景靶场（`?matrix=<proto>` 出矩阵，`?auto=<ATK>` 直接播放） |
| `/range` | 旧入口，308 跳转到 `/range3d` |
| `/frame` | 单帧速判 |
| `/system` | 指标全表、权重、已知局限 |

---

## 5. 命令行等价

| 接口 | CLI |
|---|---|
| `POST /api/v1/analyze` | `python -m icsaudit analyze <样本...>` |
| 报告导出 | `python -m icsaudit analyze <样本...> --out report.html` |
| `GET /api/v1/range/timeline` | `python -m icsaudit range --protocol modbus` |
| 三协议矩阵 | `python -m icsaudit range --matrix` |
| 档案生成 | `python -m icsaudit assess <样本...> -o archives` |
| 复现校验 | `python -m icsaudit verify archives/ASM-xxx` |
| `POST /api/v1/frame/parse` | `python -m icsaudit frame "00 01 ..."` |
| `GET /api/v1/rubric` | `python -m icsaudit rubric` |
