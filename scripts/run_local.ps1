<#
   本地无 Docker 时的启动脚本（机考兜底通道之一）。

   用法：
       powershell -ExecutionPolicy Bypass -File scripts\run_local.ps1

   它会建虚拟环境、装依赖、然后在 .env 指定的端口起服务。
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$port = 1793
if (Test-Path ".env") {
    $line = Select-String -Path ".env" -Pattern "^APP_PORT=" | Select-Object -First 1
    if ($line) { $port = ($line.Line -split "=")[1].Trim() }
}
$env:APP_PORT = "$port"

if (-not (Test-Path ".venv")) {
    Write-Host "==> 创建虚拟环境"
    python -m venv .venv
}

$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    Write-Host "[错误] 未找到 .venv\Scripts\python.exe，请确认已安装 Python 3.12" -ForegroundColor Red
    exit 1
}

Write-Host "==> 安装依赖"
& $py -m pip install -q --upgrade pip
& $py -m pip install -q -e .

Write-Host "==> 启动服务： http://127.0.0.1:$port"
& $py -m uvicorn icsaudit.api:app --host 127.0.0.1 --port $port
