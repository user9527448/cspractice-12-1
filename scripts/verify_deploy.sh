#!/usr/bin/env bash
# 部署验收脚本：逐项检查并输出 PASS/FAIL。任一项失败则退出码非 0。
# 用法：bash scripts/verify_deploy.sh [PORT]
set -uo pipefail

PORT="${1:-${APP_PORT:-1793}}"
BASE="http://127.0.0.1:${PORT}"
CONTAINER="${CONTAINER_NAME:-icsaudit}"
PASS=0
FAIL=0

row() {
  local status="$1" name="$2" detail="${3:-}"
  if [ "$status" = "PASS" ]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); fi
  printf '%-6s %-22s %s\n' "$status" "$name" "$detail"
}

echo "验收目标：${BASE}  容器：${CONTAINER}"
echo "------------------------------------------------------------"

# 1 容器健康
if command -v docker >/dev/null 2>&1; then
  health=$(docker inspect --format '{{.State.Health.Status}}' "$CONTAINER" 2>/dev/null || echo "missing")
  [ "$health" = "healthy" ] && row PASS "容器健康" "$health" || row FAIL "容器健康" "$health"
else
  row FAIL "容器健康" "docker 不可用"
fi

# 2 健康接口
body=$(curl -fsS --max-time 5 "${BASE}/api/v1/health" 2>/dev/null || true)
if printf '%s' "$body" | grep -q '"status":"ok"'; then
  ver=$(printf '%s' "$body" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
  row PASS "健康接口" "version=${ver}"
else
  row FAIL "健康接口" "${body:0:60}"
fi

# 3 首页
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "${BASE}/" 2>/dev/null || echo 000)
[ "$code" = "200" ] && row PASS "首页可达" "$code" || row FAIL "首页可达" "$code"

# 4 指标接口
rub=$(curl -fsS --max-time 5 "${BASE}/api/v1/rubric" 2>/dev/null || true)
if printf '%s' "$rub" | grep -q 'items'; then
  row PASS "指标接口" "含 items"
else
  row FAIL "指标接口" "${rub:0:60}"
fi

# 5 评测
# /analyze 成功时 303 跳转到报告页，用 -L 跟随并校验报告页本身
# 注意：不能用 -X POST，否则 303 后 curl 仍用 POST 请求报告页会 405
code=$(curl -sL -o /dev/null -w '%{http_code}' --max-time 90 -d 'preset=1' "${BASE}/analyze" 2>/dev/null || echo 000)
[ "$code" = "200" ] && row PASS "三协议评测" "$code" || row FAIL "三协议评测" "$code"

# 6 靶场时间线
tl=$(curl -fsS --max-time 30 "${BASE}/api/v1/range/timeline?protocol=modbus&attack=ATK-01" 2>/dev/null || true)
if printf '%s' "$tl" | grep -q 'normal'; then
  row PASS "靶场时间线" "含 normal 帧"
else
  row FAIL "靶场时间线" "${tl:0:60}"
fi

# 7 档案目录
if command -v docker >/dev/null 2>&1; then
  arc=$(docker exec "$CONTAINER" sh -c 'ls /app/var/archives 2>/dev/null | head -n 1' 2>/dev/null || true)
  [ -n "$arc" ] && row PASS "档案生成" "$arc" || row FAIL "档案生成" "无 ASM-* 目录"
fi

# 8 非 root
if command -v docker >/dev/null 2>&1; then
  uid=$(docker exec "$CONTAINER" id -u 2>/dev/null || echo "?")
  if [ "$uid" != "0" ] && [ "$uid" != "?" ]; then
    row PASS "非 root 运行" "uid=${uid}"
  else
    row FAIL "非 root 运行" "uid=${uid}"
  fi
fi

# 9 时区
if command -v docker >/dev/null 2>&1; then
  cdt=$(docker exec "$CONTAINER" date '+%Y-%m-%d %H:%M' 2>/dev/null || echo "?")
  hdt=$(date '+%Y-%m-%d %H:%M')
  if [ "${cdt:0:15}" = "${hdt:0:15}" ]; then
    row PASS "容器时区" "$cdt"
  else
    row FAIL "容器时区" "容器 ${cdt} / 宿主 ${hdt}"
  fi
fi

# 10 静态资源（3D 依赖）
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "${BASE}/static/vendor/three.min.js" 2>/dev/null || echo 000)
[ "$code" = "200" ] && row PASS "3D 静态资源" "$code" || row FAIL "3D 静态资源" "$code"

echo "------------------------------------------------------------"
echo "通过 ${PASS} 项，失败 ${FAIL} 项"
[ "$FAIL" -eq 0 ] || exit 1
echo "部署验收通过。"
