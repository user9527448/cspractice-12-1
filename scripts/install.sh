#!/usr/bin/env bash
# 一键安装：构建镜像、启动容器、等待健康检查通过。
# 用法：bash scripts/install.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> 1/4 检查运行环境"
if ! command -v docker >/dev/null 2>&1; then
  echo "[错误] 未找到 docker。请先安装 Docker Engine 或 Docker Desktop。" >&2
  exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "[错误] 未找到 docker compose 插件（v2）。请升级 Docker。" >&2
  exit 1
fi
docker info >/dev/null 2>&1 || { echo "[错误] Docker 守护进程未运行。" >&2; exit 1; }

echo "==> 2/4 准备配置"
if [ ! -f .env ]; then
  cp .env.example .env
  echo "    已从 .env.example 生成 .env"
fi
PORT="$(grep -E '^APP_PORT=' .env | head -n1 | cut -d= -f2 | tr -d '[:space:]')"
PORT="${PORT:-1793}"
echo "    访问端口：${PORT}"

echo "==> 3/4 构建并启动"
docker compose up -d --build

echo "==> 4/4 等待健康检查"
for _ in $(seq 1 60); do
  STATUS="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' icsaudit 2>/dev/null || echo starting)"
  case "$STATUS" in
    healthy)
      echo ""
      echo "安装完成。浏览器打开： http://127.0.0.1:${PORT}"
      echo "接口文档：        http://127.0.0.1:${PORT}/docs"
      exit 0
      ;;
    unhealthy)
      echo "[错误] 容器健康检查失败。" >&2
      echo "查看日志： docker compose logs --tail=80 icsaudit" >&2
      exit 1
      ;;
  esac
  sleep 2
done

echo "[错误] 等待超时，容器未就绪。" >&2
echo "查看日志： docker compose logs --tail=80 icsaudit" >&2
exit 1
