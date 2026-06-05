$root = $PSScriptRoot
$venvDir = Join-Path $root ".venv"
$venvPython = Join-Path $venvDir "Scripts\python.exe"

Write-Host "CloudSentinel setup" -ForegroundColor Cyan

function Test-VenvPython {
    param([string]$PythonPath)
    if (-not (Test-Path $PythonPath)) {
        return $false
    }

    & $PythonPath -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" *> $null
    return $LASTEXITCODE -eq 0
}

function Get-ProjectPython {
    $py = Get-Command py -ErrorAction SilentlyContinue
    if ($py) {
        & $py.Source -3.11 -c "import sys; print(sys.executable)" 2>$null
        if ($LASTEXITCODE -eq 0) {
            return @($py.Source, "-3.11")
        }
    }

    $python = Get-Command python -ErrorAction SilentlyContinue
    if ($python) {
        & $python.Source -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" *> $null
        if ($LASTEXITCODE -eq 0) {
            return @($python.Source)
        }
    }

    return $null
}

if (-not (Test-VenvPython $venvPython)) {
    $pythonCommand = Get-ProjectPython
    if (-not $pythonCommand) {
        Write-Host "Python 3.11+ was not found. Install Python 3.11+ and run this script again." -ForegroundColor Red
        exit 1
    }

    if (Test-Path $venvDir) {
        Write-Host "Existing virtual environment is stale or incompatible. Recreating it..." -ForegroundColor Yellow
        Remove-Item -LiteralPath $venvDir -Recurse -Force
    } else {
        Write-Host "Creating virtual environment..." -ForegroundColor Green
    }

    $pythonExe = $pythonCommand[0]
    if ($pythonCommand.Length -gt 1) {
        $pythonArg = $pythonCommand[1]
        & $pythonExe $pythonArg -m venv $venvDir
    } else {
        & $pythonExe -m venv $venvDir
    }
}

Write-Host "Installing Python dependencies..." -ForegroundColor Green
& $venvPython -m pip install --upgrade pip
& $venvPython -m pip install -r (Join-Path $root "requirements.txt")

Write-Host ""
Write-Host "Setup complete." -ForegroundColor Cyan
Write-Host "Start the platform with: .\start_all.ps1" -ForegroundColor White
