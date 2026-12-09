@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo [错误] 未检测到 Node.js，请先安装 Node.js 20.19+ 或 22.12+：https://nodejs.org/
  pause
  exit /b 1
)

if not exist "node_modules" (
  echo 首次运行，正在安装依赖 ^(npm ci^)...
  call npm ci
  if errorlevel 1 (
    echo [错误] 依赖安装失败，请检查网络连接或 Node.js 版本。
    pause
    exit /b 1
  )
)

echo.
echo 正在启动 Claude 环境检测本地服务 ^(http://127.0.0.1:4174/^)...
echo 关闭本窗口即可停止服务。
echo.
start "" "http://127.0.0.1:4174/"
call npm run dev -- --port 4174 --strictPort
pause
