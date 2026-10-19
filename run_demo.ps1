param(
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Join-Path $root '.venv\Scripts\python.exe'

if (-not (Test-Path -LiteralPath $python)) {
    throw '가상환경이 없습니다. README의 설치 단계를 먼저 실행하세요.'
}

if (-not (Test-Path -LiteralPath (Join-Path $root 'profiles\alice\config.json'))) {
    & $python -m trustbox.bootstrap
}

$launch = {
    param([string]$title, [string]$arguments)
    Start-Process -FilePath $python -ArgumentList $arguments -WorkingDirectory $root -WindowStyle Normal
}

& $launch 'Storage' '-m trustbox.storage_server --port 8000'
Start-Sleep -Milliseconds 650
& $launch 'Alice' '-m trustbox.client_app --profile alice --port 8101'
& $launch 'Bob' '-m trustbox.client_app --profile bob --port 8102'

if (-not $NoBrowser) {
    Start-Sleep -Seconds 1
    Start-Process 'http://127.0.0.1:8101'
    Start-Process 'http://127.0.0.1:8102'
}

Write-Host 'TrustBox demo started.' -ForegroundColor Cyan
Write-Host 'Alice: http://127.0.0.1:8101'
Write-Host 'Bob:   http://127.0.0.1:8102'
