$root = Split-Path -Parent $PSScriptRoot
$startup = Join-Path $root "start_all.ps1"

if (-not (Test-Path $startup)) {
    Write-Host "Could not find start_all.ps1 at $startup" -ForegroundColor Red
    exit 1
}

& $startup
