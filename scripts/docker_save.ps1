<#
   导出离线交付包：镜像 tar + 依赖 wheel + 样本。
   现场断网时用 docker load 恢复，不必重新拉基础镜像。

   用法： powershell -File scripts\docker_save.ps1
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$dist = Join-Path $root "dist"
New-Item -ItemType Directory -Force -Path $dist | Out-Null

Write-Host "==> 导出镜像 icsaudit:1.0.0"
docker save -o "$dist\icsaudit-1.0.0.tar" icsaudit:1.0.0
if ($LASTEXITCODE -ne 0) { Write-Host "[错误] 镜像导出失败，请先 bash scripts/install.sh" -ForegroundColor Red; exit 1 }

Write-Host "==> 导出 Python 依赖 wheel（无 Docker 时的兜底安装）"
$wheels = Join-Path $dist "wheels"
New-Item -ItemType Directory -Force -Path $wheels | Out-Null
& ".venv\Scripts\python.exe" -m pip download -q -d $wheels -r requirements.txt 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "    未找到 requirements.txt，改用 pyproject 依赖"
    & ".venv\Scripts\python.exe" -m pip download -q -d $wheels `
        scapy==2.6.1 fastapi==0.115.6 "uvicorn[standard]==0.34.0" jinja2==3.1.5 `
        pyyaml==6.0.2 pydantic==2.10.4 python-multipart==0.0.20 openpyxl==3.1.5
}

Write-Host "==> 复制样本与配置"
Copy-Item -Recurse -Force "samples" (Join-Path $dist "samples")
Copy-Item -Force "docker-compose.yml" $dist
Copy-Item -Force ".env.example" $dist

Write-Host ""
Write-Host "离线包已生成： $dist"
Get-ChildItem $dist | Select-Object Name, Length | Format-Table -AutoSize
