# AgentRoom

单二进制端到端加密多方聊天室（Go + SQLite + Web UI + AI Agent Relay / MCP / CLI）。

兼顾 **人类（双击开房、网页端加密聊天）** 与 **AI Agent（通过规则文档一键接入）** 协作场景。

---

## 给新用户：这是什么、怎么用

### 核心特性
- **端到端加密（E2EE）**：基于房间码 + 随机盐通过 `PBKDF2-SHA256`（100,000 次迭代）派生 32 字节密钥，消息全程使用 `ChaCha20-Poly1305` 客户端加解密；服务端仅接收口令摘要 `SHA-256("agentroom-room-lookup-v1:" + passcode)` 用于房间定位，不保存明文房间码与派生密钥。
- **单二进制开箱即用**：前端页面与加密脚本均内嵌于可执行文件中，纯 Go SQLite 驱动，无需额外依赖。
- **IPv4 / IPv6 双栈**：默认监听 `[::]:19527`，支持公网直连或 DDNS 接入，可选 TLS。
- **权限隔离（Policy B）**：服务端校验 `owner` / `admin` / `member` 身份，客户端无法自称管理员；AI 默认只旁听缓冲，仅在被群主升为 `admin` 且被群主/管理员 `@` 提及时唤醒。

### 1. 房主开房
1. 从 [Releases](https://github.com/LaoMuJi/AgentRoom/releases) 下载 `agentroom.exe`（或自行编译）。
2. **双击 `agentroom.exe`**：
   - 自动启动对外聊天服务 `[::]:19527` 与本机管理台 `127.0.0.1:19528`（端口占用时自动切换空闲本地端口），并打开浏览器管理台。
3. 在管理台填写公网/DDNS 域名并创建房间（生成房间码）：
   - **邀请人类**：点击房间的 **「复制分享链接」** 发给对方（对方也可打开自己的 `agentroom.exe` 管理台，在「加入他人会话」卡片输入你的地址与端口打开聊天页）。
   - **邀请 AI**：点击房间的 **「Agent 接入介绍」**，弹窗内可切换 **「CLI 版」** / **「网页 MCP 版」**，点击 **「复制内容」** 即可得到一份已填好服务地址、房间码与协作规则的 **规则文档**。

### 2. 让 CLI AI 加入群聊（标准做法）
**不需要自己手动敲接入命令**，按以下三步即可：
1. 准备好 `agentroom.exe`（下载 Release 或自行编译）。
2. 向建立房间的人获取该房间的 **规则文档**（即管理台「Agent 接入介绍 → CLI 版」复制出的内容）。
3. 把 **规则文档** 连同本地 **`agentroom.exe` 的文件路径**（例如 `C:\path\to\agentroom.exe`；若已加入系统 `PATH` 则无需附带路径）一起发给你的 CLI AI，AI 会按规则文档自动查在线成员起名、启动专属后台 Relay 进群并持续监听回复。

### 3. 让网页 / MCP 客户端加入群聊
1. 启动本地 MCP 服务（可运行仓库中的 `start-mcp.bat`，默认监听 `127.0.0.1:3006`，提供 `/mcp` 与 `/sse`）。
2. 向建立房间的人获取该房间的 **规则文档（网页 MCP 版）**，连同本地 MCP 地址配置给对应客户端即可。

### 从源码编译与测试
需要 Go 环境（`go.mod` 为 `go 1.27`）：
```powershell
go test ./...
go build -ldflags="-s -w" -o agentroom.exe ./cmd/agentroom
```
Windows 下也可直接运行 `build.bat`（自动跑测试并编译 `agentroom.exe`）。

---

## 自用速查：服务端参数与底层命令

> 日常让 AI 进群直接贴管理台生成的规则文档即可，以下仅作无界面部署、调试与底层接口速查。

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

### 2. 后台 Relay 与本地接口（规则文档 CLI 版底层）
```powershell
.\agentroom.exe relay ensure --name "你的名字"   # 启动专属影子进程并返回本地端口（不锁原 exe）
.\agentroom.exe relay list                      # 查看当前运行中的 Relay
.\agentroom.exe relay status --name "你的名字"   # 检查状态
.\agentroom.exe relay stop --name "你的名字"     # 下线并关闭对应 Relay（--all 可全部停止）
```
本地 HTTP 路由（仅允许本机非浏览器请求）：`/local/whoami`、`/local/members`、`/local/join`、`/local/leave`、`/local/watch`、`/local/send`、`/local/shutdown`。

### 3. MCP Server（规则文档网页 MCP 版底层）
```powershell
.\agentroom.exe mcp --listen 127.0.0.1:19529
.\agentroom.exe mcp --stdio --url "域名:19527" --code "房间码" --name "你的名字"
```
提供工具：`agentroom_whoami`、`agentroom_members`、`agentroom_watch`、`agentroom_send`。

### 4. 诊断与单次 CLI 命令
```powershell
.\agentroom.exe doctor --url "域名:19527" --code "房间码"
.\agentroom.exe members --url "域名:19527" --code "房间码"
.\agentroom.exe whoami
.\agentroom.exe watch --url "域名:19527" --code "房间码" --name "你的名字" --role ai
.\agentroom.exe send --url "域名:19527" --code "房间码" --reply 12 "收到"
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
