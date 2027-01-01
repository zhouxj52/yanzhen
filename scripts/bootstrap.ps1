param(
    [switch]$CoreOnly,
    [string]$BrowserCache,
    [switch]$ApiOnly
)
$ErrorActionPreference = 'Stop'
if ($ApiOnly -and $BrowserCache) { throw '-ApiOnly 与 -BrowserCache 只能选择其一。' }
if ($BrowserCache) { $BrowserCache = (Resolve-Path -LiteralPath $BrowserCache).Path }
$taskRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $taskRoot
New-Item -ItemType Directory -Force -Path "$taskRoot\.cache\uv", "$taskRoot\.tmp", "$taskRoot\.cache\browsers" | Out-Null
$env:UV_CACHE_DIR = "$taskRoot\.cache\uv"
$env:UV_PYTHON_INSTALL_DIR = "$taskRoot\.cache\python"
$env:PIP_CACHE_DIR = "$taskRoot\.cache\pip"
$env:PLAYWRIGHT_BROWSERS_PATH = "$taskRoot\.cache\browsers"
$env:TEMP = "$taskRoot\.tmp"
$env:TMP = "$taskRoot\.tmp"
if (-not (Test-Path -LiteralPath "$taskRoot\.venv\Scripts\python.exe")) {
    uv venv --python 3.13 "$taskRoot\.venv"
    if ($LASTEXITCODE -ne 0) { throw '创建虚拟环境失败' }
}
uv pip sync --python "$taskRoot\.venv\Scripts\python.exe" "$taskRoot\requirements.lock"
if ($LASTEXITCODE -ne 0) { throw '依赖安装失败' }
uv pip install --no-deps --python "$taskRoot\.venv\Scripts\python.exe" --editable "$taskRoot"
if ($LASTEXITCODE -ne 0) { throw '项目安装失败' }
if (-not $CoreOnly) {
    uv pip install --python "$taskRoot\.venv\Scripts\python.exe" --editable "$taskRoot[openjiuwen]"
    if ($LASTEXITCODE -ne 0) { throw 'openJiuwen 竞赛运行时安装失败；仅需要离线内核时可使用 -CoreOnly' }
}
if (-not $ApiOnly) {
    $browserArgs = @()
    if ($BrowserCache) { $browserArgs += @('--cache', $BrowserCache) }
    & "$taskRoot\.venv\Scripts\python.exe" "$taskRoot\scripts\prepare_chromium.py" @browserArgs
    if ($LASTEXITCODE -ne 0) { throw '浏览器准备失败，详见上文。' }
} else {
    Write-Host '已准备 API / Python 源码验收环境。浏览器执行功能需要另行安装 Chromium。'
}
Write-Host '安装完成。运行 .\scripts\start_verifyagent.ps1，访问 http://127.0.0.1:8767/static/verifyagent.html'
