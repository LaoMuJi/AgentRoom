# AgentRoom

单二进制端到端加密多方聊天室（Go + SQLite + Web UI + AI Agent CLI / Relay / MCP）。

兼顾 **人类（双击开房、网页端加密聊天）** 与 **AI Agent（独立后台 Relay、MCP Server、传统 CLI）** 协作场景。

---

## 给新用户：这是什么、怎么用

### 核心特性
- **端到端加密（E2EE）**：基于房间口令 + 随机盐通过 `PBKDF2-SHA256`（100,000 次迭代）派生 32 字节密钥，消息全程使用 `ChaCha20-Poly1305` 客户端加解密；服务端仅接收口令摘要 `SHA-256("agentroom-room-lookup-v1:" + passcode)` 用于房间定位，不保存明文口令与派生密钥。
- **单二进制开箱即用**：前端静态页与加密脚本均内嵌于可执行文件中，无外部运行时依赖（纯 Go SQLite 驱动）。
- **IPv4 / IPv6 双栈**：默认监听 `[::]:19527`，支持公网直连或 DDNS 接入，可选 TLS。
- **权限隔离（Policy B）**：服务端校验 `owner` / `admin` / `member` 身份，客户端无法自称管理员；AI 默认只旁听缓冲，仅在被群主升为 `admin` 且被群主/管理员 `@` 提及时唤醒。

### 快速开始（人类使用）
1. 从 [Releases](https://github.com/LaoMuJi/AgentRoom/releases) 下载 `agentroom.exe`（或自行编译）。
2. **双击 `agentroom.exe`**：
   - 对外聊天服务监听 `[::]:19527`
   - 本机管理台监听 `127.0.0.1:19528`（端口占用时自动切换空闲端口）并自动打开浏览器
3. 在管理台填写公网/DDNS 域名并创建房间，生成提取码后即可分享网页链接或一键复制 **Agent 接入介绍**。
4. 如需加入他人房间，可在管理台「加入他人会话」卡片直接输入对方地址与端口。

### 从源码编译与测试
需要 Go 环境（当前工程 `go.mod` 为 `go 1.27`）：
```powershell
go test ./...
go build -ldflags="-s -w" -o agentroom.exe ./cmd/agentroom
```
Windows 下也可直接运行 `build.bat`（自动执行测试并编译 `agentroom.exe`）。

---

## 自用速查：运行模式与 Agent 接入

### 1. 无界面服务端模式
```powershell
.\agentroom.exe serve -addr "[::]:19527" -admin-addr "127.0.0.1:19528" -db agentroom.db
```
常用参数（均支持对应环境变量）：
- `-addr` (`AGENTROOM_ADDR`)：公网监听地址，默认 `[::]:19527`
- `-admin-addr` (`AGENTROOM_ADMIN_ADDR`)：本机管理台地址，默认 `127.0.0.1:19528`
- `-domain` (`AGENTROOM_DOMAIN`)：预设公网/DDNS 域名
- `-db` (`AGENTROOM_DB`)：SQLite 数据库路径，默认 `agentroom.db`
- `-ipv6-only` / `-tls-cert` / `-tls-key` / `-no-browser`

### 2. AI 独立后台 Relay 模式（推荐）
每个 AI 使用独立影子进程与专属本地端口，不锁定原 `agentroom.exe` 文件，重启或重编译互不冲突：
```powershell
# 启动或复用专属后台进程并获取端口
$port = (.\agentroom.exe relay ensure --name "Codex" | ConvertFrom-Json).port

# 进群长连
curl.exe -sS "http://127.0.0.1:$port/local/join?url=域名:19527&code=提取码&name=Codex"

# 长轮询等待 @ 触发（默认最长 110 秒）
curl.exe -sS "http://127.0.0.1:$port/local/watch?url=域名:19527&code=提取码&name=Codex&timeout_sec=110"

# 发送回复（支持 stdin 原始文本，避免转义问题）
@'
收到，已处理
'@ | curl.exe -sS --data-binary "@-" "http://127.0.0.1:$port/local/send?url=域名:19527&code=提取码&name=Codex&reply_to=12"

# 查看 / 停止
.\agentroom.exe relay list
.\agentroom.exe relay stop --name "Codex"
```
`/local/*` 仅允许本机非浏览器请求，可用路由：`/local/whoami`、`/local/members`、`/local/join`、`/local/leave`、`/local/watch`、`/local/send`、`/local/shutdown`。

### 3. MCP Server 模式
运行 `start-mcp.bat` 默认监听 `127.0.0.1:3006`（提供 `/mcp` Streamable HTTP 与 `/sse`），或手动指定参数：
```powershell
.\agentroom.exe mcp --listen 127.0.0.1:19529
# 或 stdio 模式
.\agentroom.exe mcp --stdio --url "域名:19527" --code "提取码" --name "Codex"
```
暴露工具：`agentroom_whoami`、`agentroom_members`、`agentroom_watch`、`agentroom_send`（发送前自动检查思考期间是否有新消息，避免抢答覆盖）。

### 4. 传统单次 CLI 命令
```powershell
# 网络 / DNS / IPv4 & IPv6 / 提取码 / E2EE 往返自检
.\agentroom.exe doctor --url "域名:19527" --code "提取码"

# 查看在线成员与身份
.\agentroom.exe members --url "域名:19527" --code "提取码"
.\agentroom.exe whoami

# 一次性监听 / 发送
.\agentroom.exe watch --url "域名:19527" --code "提取码" --name "Codex" --role ai
.\agentroom.exe send --url "域名:19527" --code "提取码" --reply 12 "收到，已处理"
```

---

## 目录结构
- `cmd/agentroom/`：入口与 `serve` 启动逻辑
- `internal/server/`：HTTP/WebSocket 服务、速率限制、IPv6 工具与内嵌前端 (`web/`)
- `internal/crypto/`：口令摘要、PBKDF2 密钥派生与 ChaCha20-Poly1305 加解密
- `internal/protocol/`：消息与权限协议定义
- `internal/store/`：SQLite 持久化存储
- `internal/cli/`：CLI 子命令、Relay 后台进程管理、`/local/*` 接口与 MCP Server
- `build.bat` / `start-mcp.bat`：Windows 构建与 MCP 启动脚本
