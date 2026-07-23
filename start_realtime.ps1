# CyberSentinel - Real-Time Threat Intelligence Server Launcher for Windows
$ErrorActionPreference = "Stop"
$env:PYTHONIOENCODING = "utf-8"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $scriptDir

Write-Host "[+] CyberSentinel - Real-Time Threat Map Server" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host ""

if (Test-Path ".\venv\Scripts\python.exe") {
    $python = ".\venv\Scripts\python.exe"
} else {
    $python = "python"
}

Write-Host "[+] Starting WebSocket Server on port 5051..." -ForegroundColor Green
Write-Host "   Endpoint: ws://localhost:5051" -ForegroundColor Yellow
Write-Host ""

& $python api/realtime_server.py
