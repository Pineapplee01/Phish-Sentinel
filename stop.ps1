# ============================================================
# Phishing Sentinel - 停止所有服务
# ============================================================

Write-Host ""
Write-Host "🛑 停止 Phishing Sentinel 服务..." -ForegroundColor Yellow
Write-Host ""

# 停止后端 (uvicorn/python on port 8000)
$backendConnections = Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue
if ($backendConnections) {
    foreach ($conn in $backendConnections) {
        $process = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
        if ($process) {
            Write-Host "  停止后端进程: $($process.ProcessName) (PID: $($process.Id))" -ForegroundColor Cyan
            Stop-Process -Id $process.Id -Force
        }
    }
    Write-Host "  ✅ 后端服务已停止" -ForegroundColor Green
} else {
    Write-Host "  ℹ️  后端服务未运行" -ForegroundColor Gray
}

# 停止前端 (streamlit on port 8501)
$frontendConnections = Get-NetTCPConnection -LocalPort 8501 -ErrorAction SilentlyContinue
if ($frontendConnections) {
    foreach ($conn in $frontendConnections) {
        $process = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
        if ($process) {
            Write-Host "  停止前端进程: $($process.ProcessName) (PID: $($process.Id))" -ForegroundColor Cyan
            Stop-Process -Id $process.Id -Force
        }
    }
    Write-Host "  ✅ 前端服务已停止" -ForegroundColor Green
} else {
    Write-Host "  ℹ️  前端服务未运行" -ForegroundColor Gray
}

Write-Host ""
Write-Host "🎉 清理完成！" -ForegroundColor Green
Write-Host ""
