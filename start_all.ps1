# CyberSentinel - Start All Services for Windows
$ErrorActionPreference = "Continue"
$env:PYTHONIOENCODING = "utf-8"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $scriptDir

Write-Host "[+] CyberSentinel - Starting All Services..." -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host ""

if (Test-Path ".\venv\Scripts\python.exe") {
    $python = ".\venv\Scripts\python.exe"
} else {
    $python = "python"
}

Write-Host "Starting services:" -ForegroundColor Green
Write-Host "  1. Flask API Server (port 5050)" -ForegroundColor White
Write-Host "  2. Real-Time Threat Server (port 5051)" -ForegroundColor White
Write-Host ""
Write-Host "Dashboard available at: http://localhost:5050/dashboard" -ForegroundColor Yellow
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "[+] Starting Real-Time Threat Server in background..." -ForegroundColor Green
$realtimeJob = Start-Job -ScriptBlock {
    param($pyPath, $workDir)
    $env:PYTHONIOENCODING = "utf-8"
    Set-Location $workDir
    & $pyPath api/realtime_server.py
} -ArgumentList (Resolve-Path $python).Path, $scriptDir

Start-Sleep -Seconds 2

try {
    Write-Host "[+] Starting Flask API Server..." -ForegroundColor Green
    Write-Host ""
    & $python api/app.py
} finally {
    Write-Host ""
    Write-Host "[!] Shutting down Real-Time Threat Server..." -ForegroundColor Yellow
    Stop-Job $realtimeJob -ErrorAction SilentlyContinue
    Remove-Job $realtimeJob -ErrorAction SilentlyContinue
    Write-Host "[OK] All services stopped" -ForegroundColor Green
}
