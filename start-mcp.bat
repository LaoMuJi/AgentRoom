@echo off
title AgentRoom MCP Server
cd /d "%~dp0"

if not exist "agentroom.exe" (
    echo [ERROR] agentroom.exe not found. Please build first: go build -o agentroom.exe ./cmd/agentroom
    pause
    exit /b 1
)

echo Starting local MCP server (Streamable HTTP + SSE)...
echo Listen: 127.0.0.1:3006  Paths: /mcp, /sse
echo Tip: Double-click agentroom.exe separately to run the main chatroom server.
echo.

"agentroom.exe" mcp --listen 127.0.0.1:3006 %*

echo.
echo MCP server exited.
pause
