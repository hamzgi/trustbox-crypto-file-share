[CmdletBinding()]
param(
    [int]$Port = 8000,
    [string]$StorageDir
)

$ErrorActionPreference = 'Stop'
$trustBoxRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$trustBoxPython = Join-Path $trustBoxRoot '.venv\Scripts\python.exe'
$trustBoxStorage = if ($StorageDir) { $StorageDir } else { Join-Path $trustBoxRoot 'lan_data\storage' }

if (-not (Test-Path -LiteralPath $trustBoxPython)) {
    throw '가상환경이 없습니다. README_LAN.md의 설치 단계를 먼저 실행하세요.'
}
if (Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue) {
    throw "포트 $Port 를 이미 다른 프로그램이 사용 중입니다. -Port 옵션으로 다른 포트를 지정하세요."
}

$trustBoxAddresses = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
    Select-Object -ExpandProperty IPAddress

Write-Host "TrustBox 암호문 저장 서버를 LAN에 공개합니다: 0.0.0.0:$Port" -ForegroundColor Cyan
if ($trustBoxAddresses) {
    Write-Host 'Alice와 Bob 설정에 아래 주소 중 현재 Wi-Fi 어댑터의 주소를 사용하세요:'
    $trustBoxAddresses | ForEach-Object { Write-Host "  http://$_`:$Port" }
}
Write-Warning 'Windows 방화벽이 묻는 경우 개인 네트워크에서만 Python 접근을 허용하세요. 이 서버는 평문이나 개인키를 받지 않습니다.'
Write-Host 'Ctrl+C를 누르면 저장 서버가 종료됩니다.'
& $trustBoxPython -m trustbox.storage_server --host 0.0.0.0 --port $Port --storage-dir $trustBoxStorage
