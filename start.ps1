# CyberSentinel - One-click API Launcher for Windows
$ErrorActionPreference = "Stop"
$env:PYTHONIOENCODING = "utf-8"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $scriptDir

Write-Host "[+] CyberSentinel - Starting API Server..." -ForegroundColor Cyan
Write-Host ""

if (Test-Path ".\venv\Scripts\python.exe") {
    $python = ".\venv\Scripts\python.exe"
} else {
    $python = "python"
}

Write-Host "[!] Dashboard available at: http://localhost:5050/dashboard" -ForegroundColor Yellow
Write-Host "[!] For real-time threat map, also run: .\start_realtime.ps1" -ForegroundColor Yellow
Write-Host ""

& $python api/app.py
