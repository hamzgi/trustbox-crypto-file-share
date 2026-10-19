[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('alice', 'bob')]
    [string]$Role,

    [string]$ProfilesDir,

    [int]$Port = 0
)

$ErrorActionPreference = 'Stop'
$trustBoxRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$trustBoxPython = Join-Path $trustBoxRoot '.venv\Scripts\python.exe'
$trustBoxProfiles = if ($ProfilesDir) { $ProfilesDir } else { Join-Path $trustBoxRoot 'lan_profiles' }
$trustBoxConfig = Join-Path $trustBoxProfiles "$Role\config.json"

if (-not (Test-Path -LiteralPath $trustBoxPython)) {
    throw '가상환경이 없습니다. README_LAN.md의 설치 단계를 먼저 실행하세요.'
}
if (-not (Test-Path -LiteralPath $trustBoxConfig -PathType Leaf)) {
    throw "LAN 프로필이 없습니다. 먼저 .\setup_lan_device.ps1 -Role $Role -StorageUrl http://서버IP:8000 을 실행하세요."
}
if ($Port -eq 0) {
    $Port = if ($Role -eq 'alice') { 8101 } else { 8102 }
}
if (Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue) {
    throw "로컬 포트 $Port 를 이미 다른 프로그램이 사용 중입니다. -Port 옵션으로 다른 포트를 지정하세요."
}

Write-Host "TrustBox $Role 로컬 클라이언트를 시작합니다." -ForegroundColor Cyan
Write-Host "이 노트북의 브라우저에서 http://127.0.0.1:$Port 를 여세요."
Write-Host 'Ctrl+C를 누르면 이 로컬 클라이언트가 종료됩니다.'
& $trustBoxPython -m trustbox.client_app --profile $Role --profiles-root $trustBoxProfiles --host 127.0.0.1 --port $Port
