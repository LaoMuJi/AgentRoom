@echo off
title Build AgentRoom
cd /d "%~dp0"

echo [1/2] Running tests: go test ./...
go test ./...
if errorlevel 1 (
    echo.
    echo [ERROR] Tests failed. Build aborted.
    pause
    exit /b 1
)

echo.
echo [2/2] Building: go build -ldflags="-s -w" -o agentroom.exe ./cmd/agentroom
go build -ldflags="-s -w" -o agentroom.exe ./cmd/agentroom
if errorlevel 1 (
    echo.
    echo [ERROR] Build failed. If agentroom.exe is running, close it and start-mcp.bat first.
    pause
    exit /b 1
)

echo.
echo [OK] Build succeeded: agentroom.exe
echo Restart agentroom.exe (and start-mcp.bat if used) to apply changes.
pause
