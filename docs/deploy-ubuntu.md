# Ubuntu 22.04 部署与验收

> 对应任务书 P1「一键部署、断网可用」与开发环境要求「Ubuntu 22.04 / B/S / 端口为学号后四位」。
> 本文同时是**验收清单**：每一条都能用命令复现，不靠主观判断。

**当前状态说明**：本项目在 Windows 11 + Docker Desktop 上完成开发与全部功能验证；
Ubuntu 22.04 的部署脚本与验收清单已备好，但**尚未在 Ubuntu 实机上执行过**。
这一条已记入报告第 9 章「工程局限」第 5 项，不做隐瞒。

---

## 一、前置条件

| 项 | 要求 | 检查命令 |
|---|---|---|
| 系统 | Ubuntu 22.04 LTS | `lsb_release -a` |
| Docker | Engine 20.10+ | `docker version --format '{{.Server.Version}}'` |
| Compose | v2（`docker compose`，非 `docker-compose`） | `docker compose version` |
| 端口 | 1793 空闲 | `ss -lntp \| grep 1793` |
| 磁盘 | ≥ 2 GB 可用 | `df -h /` |

---

## 二、部署步骤

### 2.1 安装 Docker（离线环境见 2.2）

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | \
  sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo usermod -aG docker $USER      # 重新登录生效
```

### 2.2 无外网时的替代路径

```bash
# 在有网机器上导出镜像
docker save icsaudit:1.1.0 -o icsaudit-v1.1.0.tar

# 目标机导入
docker load -i icsaudit-v1.1.0.tar
docker compose up -d --no-build     # 直接使用已导入的镜像
```

### 2.3 部署

```bash
cd /opt/icsaudit            # 把项目放这里
cp .env.example .env        # 端口默认 1793（学号后四位）
bash scripts/install.sh
```

`install.sh` 会依次：检查 Docker → 生成 `.env` → 构建镜像 → 启动容器 → 轮询健康检查。
末行预期输出：

```
安装完成。浏览器打开： http://127.0.0.1:1793
```

---

## 三、验收清单

逐条执行，全部通过才算部署成功。

| # | 检查项 | 命令 | 期望 |
|---|---|---|---|
| 1 | 容器状态 | `docker compose ps` | `Up (healthy)` |
| 2 | 健康接口 | `curl -s localhost:1793/api/v1/health` | `{"status":"ok",...,"version":"1.1.0"}` |
| 3 | 首页可达 | `curl -s -o /dev/null -w '%{http_code}' localhost:1793/` | `200` |
| 4 | 指标接口 | `curl -s localhost:1793/api/v1/rubric \| head -c 80` | 含 `items` 与四维 |
| 5 | 三协议评分 | `curl -s -X POST -d 'preset=1' localhost:1793/analyze -o /dev/null -w '%{http_code}'` | `200` |
| 6 | 靶场接口 | `curl -s 'localhost:1793/api/v1/range/timeline?protocol=modbus&attack=ATK-01' \| head -c 60` | 含 `frames` 或 `normal` |
| 7 | 档案生成 | `docker exec icsaudit ls /app/var/archives` | 有 `ASM-*` 目录 |
| 8 | 断网可用 | 断开外网后重复 3、4 | 仍为 `200` |
| 9 | 非 root 运行 | `docker exec icsaudit id -u` | 非 `0` |
| 10 | 时区 | `docker exec icsaudit date` | 与宿主机一致（Asia/Shanghai） |

### 一键验收脚本

```bash
bash scripts/verify_deploy.sh
```

输出每项 `PASS/FAIL` 与汇总；任一项 FAIL 时退出码非 0。

---

## 四、常见问题

**docker.io 拉取超时或 DNS 污染**
现象：`dial tcp: lookup registry-1.docker.io ... i/o timeout`。
处置：使用镜像加速，或按 2.2 走离线导入。

```bash
# 临时加速
sudo mkdir -p /etc/docker
echo '{"registry-mirrors":["https://docker.m.daocloud.io"]}' | sudo tee /etc/docker/daemon.json
sudo systemctl restart docker
```

**端口被占用**
`ss -lntp | grep 1793` 找到占用者；或改 `.env` 里的 `APP_PORT` 后 `docker compose up -d`。
注意：任务书要求端口为学号后四位，改端口需在报告中说明原因。

**容器起不来 / 一直 unhealthy**
```bash
docker compose logs --tail 50
```
常见原因：`.env` 缺失（`APP_PORT` 未定义）、数据库目录权限、镜像未构建。

**SELinux / AppArmor 导致挂载失败**
```bash
docker compose down
sudo chcon -Rt svirt_sandbox_file_t ./var 2>/dev/null || true
docker compose up -d
```

**中文显示为方块**
镜像内未装中文字体时，PDF/截图会缺字；Web 页面不受影响。如需导出文档再装：
```bash
sudo apt-get install -y fonts-wqy-zenhei
```

---

## 五、与 Windows 开发环境的差异

| 项 | Windows（已验证） | Ubuntu（待验证） |
|---|---|---|
| Docker | Docker Desktop 29.6.2 | Engine + compose plugin |
| 端口映射 | 1793:8000 | 相同 |
| 数据卷 | 命名卷 `icsaudit-data` | 相同 |
| 换行 | 开发用 CRLF，仓库用 LF（`.gitattributes`） | 无影响 |
| 字体 | 系统自带宋体 | 需装文泉驿（仅影响文档导出） |

---

## 六、验收记录（待填）

执行 `bash scripts/verify_deploy.sh` 后，把输出粘贴在此：

```
（待实测填写）
```

| 项 | 结果 | 备注 |
|---|---|---|
| 系统版本 | | |
| Docker 版本 | | |
| 部署耗时 | | |
| 验收 10 项 | | 全部 PASS / 未通过项 |
| 断网复测 | | |
