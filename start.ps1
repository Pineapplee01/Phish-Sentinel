# Phishing Sentinel Launcher

$PYTHON = "D:\Anaconda\envs\phish-sentinel\python.exe"
$ROOT = $PSScriptRoot
$BACKEND_PORT = 8000
$FRONTEND_PORT = 8501

Clear-Host
Write-Host "========================================"
Write-Host "  Phishing Sentinel - Starting..."
Write-Host "========================================"

if (-not (Test-Path $PYTHON)) {
    Write-Host "[ERROR] Python not found"
    Read-Host "Press Enter"
    exit 1
}
Write-Host "[OK] Python found"

$conn8000 = Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue
if ($conn8000) { Stop-Process -Id $conn8000.OwningProcess -Force -ErrorAction SilentlyContinue }

$conn8501 = Get-NetTCPConnection -LocalPort 8501 -ErrorAction SilentlyContinue
if ($conn8501) { Stop-Process -Id $conn8501.OwningProcess -Force -ErrorAction SilentlyContinue }

Start-Sleep -Seconds 1
Write-Host "[OK] Ports cleared"

Write-Host "[..] Starting Backend..."
$backendProc = Start-Process -FilePath $PYTHON -ArgumentList "main.py" -WorkingDirectory "$ROOT\backend" -PassThru
Write-Host "[OK] Backend http://localhost:$BACKEND_PORT"

Start-Sleep -Seconds 2

Write-Host "[..] Starting Frontend..."
$frontendProc = Start-Process -FilePath $PYTHON -ArgumentList "-m","streamlit","run","$ROOT\frontend\app.py","--server.port","$FRONTEND_PORT","--server.headless","true" -PassThru
Write-Host "[OK] Frontend http://localhost:$FRONTEND_PORT"

Start-Sleep -Seconds 3

Write-Host ""
Write-Host "========================================"
Write-Host "  All services started!"
Write-Host "========================================"
Write-Host "  Backend:  http://localhost:$BACKEND_PORT"
Write-Host "  Docs:     http://localhost:$BACKEND_PORT/docs"
Write-Host "  Frontend: http://localhost:$FRONTEND_PORT"
Write-Host ""

Start-Process "http://localhost:$FRONTEND_PORT"

Write-Host "Press Enter to stop all services..."
Read-Host

Stop-Process -Id $backendProc.Id -Force -ErrorAction SilentlyContinue
Stop-Process -Id $frontendProc.Id -Force -ErrorAction SilentlyContinue
Write-Host "[OK] Stopped"
