[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('alice', 'bob')]
    [string]$Role,

    [Parameter(Mandatory = $true)]
    [string]$StorageUrl,

    [string]$ProfilesDir
)

$ErrorActionPreference = 'Stop'
$trustBoxRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$trustBoxPython = Join-Path $trustBoxRoot '.venv\Scripts\python.exe'
$trustBoxProfiles = if ($ProfilesDir) { $ProfilesDir } else { Join-Path $trustBoxRoot 'lan_profiles' }

if (-not (Test-Path -LiteralPath $trustBoxPython)) {
    throw '가상환경이 없습니다. README_LAN.md의 설치 단계를 먼저 실행하세요.'
}

& $trustBoxPython -m trustbox.device_setup set-server --role $Role --profiles-dir $trustBoxProfiles --storage-url $StorageUrl
