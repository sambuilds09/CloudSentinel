# CloudSentinel - Full Platform Startup Script
# Run this from the CloudSentinel root directory

$venv = "$PSScriptRoot\.venv\Scripts\python.exe"
$base = $PSScriptRoot

Write-Host "CloudSentinel Platform Starting..." -ForegroundColor Cyan

if (-not (Test-Path $venv)) {
    Write-Host "Virtual environment not found. Run .\setup-all.ps1 first." -ForegroundColor Red
    exit 1
}

& $venv -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Virtual environment is stale or incompatible. Run .\setup-all.ps1 first." -ForegroundColor Red
    exit 1
}

$dbPath = ($base -replace '\\', '/') + "/cloudsentinel.db"
$env:DATABASE_URL = "sqlite:///$dbPath"
if (-not $env:JWT_SECRET) {
    $env:JWT_SECRET = "cloudsentinel_super_secret_key_123"
}
$env:LOG_COLLECTOR_URL = "http://127.0.0.1:8003/logs"
$env:AUTH_URL = "http://127.0.0.1:8002"
$env:LOG_URL = "http://127.0.0.1:8003"
$env:THREAT_URL = "http://127.0.0.1:8004"
$env:INCIDENT_URL = "http://127.0.0.1:8005"
$env:ALERT_URL = "http://127.0.0.1:8006"
$env:METRICS_URL = "http://127.0.0.1:8007"
$env:FRONTEND_ORIGINS = "http://localhost:8080,http://127.0.0.1:8080"

$services = [ordered]@{
    "log-collector"    = 8003;
    "auth-service"     = 8002;
    "incident-service" = 8005;
    "alert-service"    = 8006;
    "metrics-service"  = 8007;
    "threat-detector"  = 8004;
    "api-gateway"      = 8001;
}

foreach ($name in $services.Keys) {
    $port = $services[$name]
    $dir  = "$base\services\$name"
    Write-Host "  Starting $name on port $port..." -ForegroundColor Green
    Start-Process -FilePath $venv `
        -ArgumentList "-m uvicorn main:app --host 127.0.0.1 --port $port" `
        -WorkingDirectory $dir `
        -WindowStyle Hidden
    Start-Sleep -Milliseconds 800
}

# Start Frontend
Write-Host "  Starting Frontend on port 8080..." -ForegroundColor Green
Start-Process -FilePath $venv `
    -ArgumentList "-m http.server 8080" `
    -WorkingDirectory "$base\frontend" `
    -WindowStyle Hidden

Write-Host ""
Write-Host "All services starting. Waiting 15 seconds for initialization..." -ForegroundColor Yellow
Start-Sleep -Seconds 15

# Health check
Write-Host ""
Write-Host "Health Checks:" -ForegroundColor Cyan
$checks = @{
    "api-gateway"      = 8001;
    "auth-service"     = 8002;
    "log-collector"    = 8003;
    "threat-detector"  = 8004;
    "incident-service" = 8005;
    "alert-service"    = 8006;
    "metrics-service"  = 8007;
}
foreach ($svc in $checks.Keys) {
    $port = $checks[$svc]
    try {
        $r = Invoke-RestMethod -Uri "http://127.0.0.1:$port/health" -TimeoutSec 3
        Write-Host "  [UP]   $svc -> $($r.status)" -ForegroundColor Green
    } catch {
        Write-Host "  [DOWN] $svc (port $port)" -ForegroundColor Red
    }
}

Write-Host ""
Write-Host "Dashboard: http://localhost:8080" -ForegroundColor Cyan
Write-Host "API Docs:  http://localhost:8001/docs" -ForegroundColor Cyan
Write-Host "Login with: admin / admin123" -ForegroundColor White
