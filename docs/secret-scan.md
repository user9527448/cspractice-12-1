# 配置与密钥扫描记录

> 生成时间：2026-12-02 17:34:13　扫描文件：83 个
> 由 `scripts/secret_scan.py` 自动生成，可重复执行复核。

## 扫描范围

- 目录：`icsaudit/`、`scripts/`、`tests/`、`data/`、`.github/`
- 文件：`Dockerfile`、`docker-compose.yml`、`pyproject.toml`、`.env.example`、`README.md`
- 排除：`__pycache__`、`.git`、`.venv`、`var/`、`archives/`、第三方 `vendor/`

## 判定规则

| 等级 | 规则 |
|---|---|
| 高危 | AWS Access Key、私钥块、GitHub Token、通用 API Key 形态 |
| 中危 | `password/secret/token/api_key` 等字段被赋了非占位符的值 |
| 白名单 | 占位符（`xxx`、`<...>`、`${VAR}`、`os.environ`）、空值、布尔值 |

## 结果

- 高危命中：**0**
- 中危命中：**0**

未发现硬编码凭据。

## 环境变量处理

- `.env` 存在于工作区（应在 .gitignore 中，且不提交）
- `.env.example` 暴露的配置项：APP_PORT, APP_INNER_PORT, LOG_LEVEL, MAX_UPLOAD_MB
- `.env` 未被 git 跟踪

## 结论

配置项全部通过环境变量注入，仓库中不含任何真实凭据；`.env` 仅本地存在且不入库，仓库内只有 `.env.example` 说明配置项。

## 复核方式

```bash
python scripts/secret_scan.py
```

或使用业界工具交叉验证：

```bash
pip install detect-secrets && detect-secrets scan --all-files
```
