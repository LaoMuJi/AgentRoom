package cli

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentroom/internal/crypto"
	"agentroom/internal/protocol"

	"github.com/gorilla/websocket"
)

const (
	mcpProtocolVersion = "2025-03-26"
	mcpSSEProtoVersion = "2024-11-05"
	mcpDefaultListen   = "127.0.0.1:19529"
	mcpDefaultTimeout  = 110
	mcpMaxTimeout      = 110
	mcpMinTimeout      = 5
	mcpDefaultBuffer   = 20
	mcpSessionIdleTTL  = 15 * time.Minute
	mcpSSEKeepAlive    = 20 * time.Second
)

type mcpDefaults struct {
	URL  string
	Code string
	Name string
	Role string
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpCallResult struct {
	Content []mcpTextContent `json:"content"`
	IsError bool             `json:"isError,omitempty"`
}

type mcpSSEClient struct {
	id        string
	msgCh     chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

func (c *mcpSSEClient) send(data []byte) bool {
	select {
	case <-c.done:
		return false
	default:
	}
	select {
	case c.msgCh <- data:
		return true
	case <-c.done:
		return false
	default:
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case c.msgCh <- data:
		return true
	case <-c.done:
		return false
	case <-timer.C:
		fmt.Fprintf(os.Stderr, "[mcp] SSE send buffer full for session %s, dropping message\n", c.id)
		return false
	}
}

func (c *mcpSSEClient) close() {
	c.closeOnce.Do(func() {
		close(c.done)
	})
}

type cachedRoomAuth struct {
	Info     *joinInfo
	RoomKey  []byte
	CachedAt time.Time
}

type relayRuntimeMeta struct {
	DedicatedName string
	SourceExe     string
	SourceHash    string
	RelayToken    string
	OnShutdown    func()
}

type mcpServer struct {
	defaults     mcpDefaults
	pool         *mcpSessionPool
	sseMu        sync.Mutex
	sseClients   map[string]*mcpSSEClient
	authMu       sync.Mutex
	roomAuth     map[string]cachedRoomAuth
	activityMu   sync.Mutex
	lastActivity time.Time
	relayMeta    *relayRuntimeMeta
}

func newMCPServer(defaults mcpDefaults) *mcpServer {
	if defaults.Role == "" {
		defaults.Role = protocol.RoleAI
	}
	return &mcpServer{
		defaults:     defaults,
		pool:         newMCPSessionPool(),
		sseClients:   make(map[string]*mcpSSEClient),
		roomAuth:     make(map[string]cachedRoomAuth),
		lastActivity: time.Now(),
	}
}

func (s *mcpServer) touchActivity() {
	s.activityMu.Lock()
	s.lastActivity = time.Now()
	s.activityMu.Unlock()
}

func (s *mcpServer) getLastActivity() time.Time {
	s.activityMu.Lock()
	defer s.activityMu.Unlock()
	return s.lastActivity
}

func (s *mcpServer) Close() {
	s.sseMu.Lock()
	for id, c := range s.sseClients {
		c.close()
		delete(s.sseClients, id)
	}
	s.sseMu.Unlock()
	s.pool.closeAll()
}

func (s *mcpServer) httpHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", s.handleHTTP)
	mux.HandleFunc("/sse", s.handleSSE)
	mux.HandleFunc("/messages", s.handleSSEMessage)
	mux.HandleFunc("/health", s.handleHealth)
	s.registerLocalRoutes(mux)
	return mux
}

func (s *mcpServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	payload := map[string]any{
		"ok":       true,
		"mode":     "mcp-relay",
		"pid":      os.Getpid(),
		"sessions": s.pool.activeCount(),
	}
	if s.relayMeta != nil {
		if s.relayMeta.DedicatedName != "" {
			payload["name"] = s.relayMeta.DedicatedName
		}
		payload["source_exe"] = s.relayMeta.SourceExe
		payload["source_hash"] = s.relayMeta.SourceHash
	}
	_ = json.NewEncoder(w).Encode(payload)
}

func cmdMCP(args []string) {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	listen := fs.String("listen", mcpDefaultListen, "Streamable HTTP listen address (local loopback recommended)")
	stdio := fs.Bool("stdio", false, "run MCP server over stdio instead of Streamable HTTP")
	rawURL := fs.String("url", "", "default chatroom server address")
	code := fs.String("code", "", "default room passcode")
	name := fs.String("name", "", "default agent name")
	role := fs.String("role", protocol.RoleAI, "default role (ai or human)")
	daemonChild := fs.Bool("daemon-child", false, "internal flag for shadow-copy relay process")
	dedicatedName := fs.String("dedicated-name", "", "internal flag for per-AI dedicated relay name")
	sourceExe := fs.String("source-exe", "", "internal flag for source executable path")
	sourceHash := fs.String("source-hash", "", "internal flag for source executable sha256")
	relayToken := fs.String("relay-token", "", "internal flag for local control token")
	idleExit := fs.Duration("idle-exit", 30*time.Minute, "exit daemon after all sessions stay empty for this duration (0 disables)")
	_ = fs.Parse(args)

	srv := newMCPServer(mcpDefaults{
		URL:  strings.TrimSpace(*rawURL),
		Code: strings.TrimSpace(*code),
		Name: strings.TrimSpace(*name),
		Role: strings.ToLower(strings.TrimSpace(*role)),
	})
	defer srv.Close()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	if *stdio {
		go func() {
			<-sigCh
			srv.Close()
			os.Exit(0)
		}()
		if err := srv.serveStdio(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "[mcp] stdio error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	var httpSrv *http.Server
	var shutdownOnce sync.Once
	triggerShutdown := func(reason string) {
		shutdownOnce.Do(func() {
			if reason == "restart_required" {
				srv.pool.closeAllWithReason("restart_required")
			}
			srv.Close()
			if httpSrv != nil {
				_ = httpSrv.Close()
			}
		})
	}

	if *daemonChild || strings.TrimSpace(*relayToken) != "" {
		srv.relayMeta = &relayRuntimeMeta{
			DedicatedName: strings.TrimSpace(*dedicatedName),
			SourceExe:     strings.TrimSpace(*sourceExe),
			SourceHash:    strings.TrimSpace(*sourceHash),
			RelayToken:    strings.TrimSpace(*relayToken),
			OnShutdown:    func() { triggerShutdown("shutdown") },
		}
	}

	httpSrv = &http.Server{
		Addr:    *listen,
		Handler: srv.httpHandler(),
	}
	go func() {
		<-sigCh
		triggerShutdown("signal")
	}()

	if *daemonChild {
		stopMon := make(chan struct{})
		defer close(stopMon)
		go srv.runDaemonMonitors(stopMon, *idleExit, triggerShutdown)
	}

	fmt.Fprintf(os.Stderr, "[mcp] Streamable HTTP listening on http://%s/mcp\n", *listen)
	fmt.Fprintf(os.Stderr, "[mcp] Legacy HTTP+SSE listening on http://%s/sse\n", *listen)
	fmt.Fprintf(os.Stderr, "[mcp] Local fast HTTP listening on http://%s/local/*\n", *listen)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "[mcp] server error: %v\n", err)
		os.Exit(1)
	}
}

func setMCPCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, Mcp-Session-Id")
}

func newSSESessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *mcpServer) handleSSE(w http.ResponseWriter, r *http.Request) {
	setMCPCORS(w)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	sessionID, err := newSSESessionID()
	if err != nil {
		http.Error(w, "failed to create session", http.StatusInternalServerError)
		return
	}
	client := &mcpSSEClient{
		id:    sessionID,
		msgCh: make(chan []byte, 64),
		done:  make(chan struct{}),
	}
	s.sseMu.Lock()
	s.sseClients[sessionID] = client
	s.sseMu.Unlock()
	defer func() {
		s.sseMu.Lock()
		if cur, exists := s.sseClients[sessionID]; exists && cur == client {
			delete(s.sseClients, sessionID)
		}
		s.sseMu.Unlock()
		client.close()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	if _, err := fmt.Fprintf(w, "event: endpoint\ndata: /messages?sessionId=%s\n\n", sessionID); err != nil {
		return
	}
	flusher.Flush()

	ticker := time.NewTicker(mcpSSEKeepAlive)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-client.done:
			return
		case msg := <-client.msgCh:
			if _, err := fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *mcpServer) handleSSEMessage(w http.ResponseWriter, r *http.Request) {
	setMCPCORS(w)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("sessionId"))
	if sessionID == "" {
		http.Error(w, "missing sessionId", http.StatusBadRequest)
		return
	}
	s.sseMu.Lock()
	client, exists := s.sseClients[sessionID]
	s.sseMu.Unlock()
	if !exists {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		writeJSONRPC(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "failed to read body"},
		})
		return
	}
	w.WriteHeader(http.StatusAccepted)
	go func() {
		resp, ok := s.handleRPC(body)
		if !ok {
			return
		}
		data, err := json.Marshal(resp)
		if err != nil {
			return
		}
		client.send(data)
	}()
}

func (s *mcpServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	setMCPCORS(w)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		writeJSONRPC(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "failed to read body"},
		})
		return
	}
	resp, ok := s.handleRPC(body)
	if !ok {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSONRPC(w, http.StatusOK, resp)
}

func writeJSONRPC(w http.ResponseWriter, status int, resp jsonRPCResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *mcpServer) serveStdio(r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)
	var writeMu sync.Mutex
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		resp, ok := s.handleRPC(line)
		if !ok {
			continue
		}
		writeMu.Lock()
		err := enc.Encode(resp)
		writeMu.Unlock()
		if err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *mcpServer) handleRPC(raw []byte) (jsonRPCResponse, bool) {
	var req jsonRPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "invalid JSON"},
		}, true
	}
	// Notifications have no id.
	isNotification := len(bytes.TrimSpace(req.ID)) == 0 || bytes.Equal(bytes.TrimSpace(req.ID), []byte("null"))
	switch req.Method {
	case "initialize":
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &initParams)
		protoVersion := mcpProtocolVersion
		if initParams.ProtocolVersion == mcpSSEProtoVersion || initParams.ProtocolVersion == mcpProtocolVersion {
			protoVersion = initParams.ProtocolVersion
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protoVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "agentroom-mcp",
					"version": "1.0.0",
				},
			},
		}, true
	case "notifications/initialized", "notifications/cancelled":
		return jsonRPCResponse{}, false
	case "ping":
		if isNotification {
			return jsonRPCResponse{}, false
		}
		return jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true
	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": mcpToolsList()},
		}, true
	case "tools/call":
		var params mcpToolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "invalid tool call params"},
			}, true
		}
		res := s.callTool(params.Name, params.Arguments)
		return jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: res}, true
	default:
		if isNotification {
			return jsonRPCResponse{}, false
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: "method not found: " + req.Method},
		}, true
	}
}

func mcpToolsList() []mcpToolDef {
	commonProps := map[string]any{
		"name": map[string]any{"type": "string", "description": "Agent display name (must stay consistent across calls for the same session)"},
		"url":  map[string]any{"type": "string", "description": "Optional room server URL overriding MCP server default"},
		"code": map[string]any{"type": "string", "description": "Optional room passcode overriding MCP server default"},
	}
	cloneProps := func(extra map[string]any) map[string]any {
		out := make(map[string]any, len(commonProps)+len(extra))
		for k, v := range commonProps {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}

	return []mcpToolDef{
		{
			Name:        "agentroom_whoami",
			Description: "Return the local persisted identity (name, client_id, role) for the given session name.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": cloneProps(nil),
			},
		},
		{
			Name:        "agentroom_members",
			Description: "List online owner, admins, and AI agents in the room. Call this before choosing a name to avoid duplicates and before @mentioning someone.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": cloneProps(nil),
			},
		},
		{
			Name:        "agentroom_watch",
			Description: "Wait (long-poll) on a persistent background WebSocket connection for an @mention trigger. Returns status='timeout' without disconnecting if nothing triggered within timeout_sec.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": cloneProps(map[string]any{
					"timeout_sec": map[string]any{"type": "integer", "description": "Long-poll timeout in seconds (5-110, default 110)"},
					"buffer":      map[string]any{"type": "integer", "description": "Maximum buffered background messages (default 20)"},
				}),
			},
		},
		{
			Name:        "agentroom_send",
			Description: "Send an encrypted message to the room. Automatically checks for newer peer messages sent while thinking; returns blocked=true and new_messages if stale unless force=true.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": cloneProps(map[string]any{
					"content":  map[string]any{"type": "string", "description": "Plaintext message content to encrypt and send"},
					"reply_to": map[string]any{"type": "integer", "description": "Optional sequence number of message being replied to"},
					"force":    map[string]any{"type": "boolean", "description": "Set true to bypass stale-message guard"},
				}),
				"required": []string{"content"},
			},
		},
	}
}

func mcpJSONResult(v any, isErr bool) mcpCallResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return mcpCallResult{
			Content: []mcpTextContent{{Type: "text", Text: err.Error()}},
			IsError: true,
		}
	}
	return mcpCallResult{
		Content: []mcpTextContent{{Type: "text", Text: string(b)}},
		IsError: isErr,
	}
}

func mcpErrResult(msg string) mcpCallResult {
	return mcpJSONResult(map[string]any{"ok": false, "error": msg}, true)
}

func (s *mcpServer) resolveArgs(name, rawURL, code string) (localConfig, string, string, string, error) {
	n := strings.TrimSpace(name)
	if n == "" {
		n = s.defaults.Name
	}
	u := strings.TrimSpace(rawURL)
	if u == "" {
		u = s.defaults.URL
	}
	c := strings.TrimSpace(code)
	if c == "" {
		c = s.defaults.Code
	}
	var cfgPath string
	if n != "" {
		cfgPath = configPathForName(n)
	} else {
		cfgPath = defaultConfigPath()
	}
	cfg := loadConfig(cfgPath)
	if u != "" {
		cfg.URL = u
	}
	if c != "" {
		cfg.Code = c
	}
	if n != "" {
		cfg.Name = n
	}
	if s.defaults.Role != "" {
		cfg.Role = s.defaults.Role
	}
	if cfg.URL == "" {
		return cfg, "", "", "", fmt.Errorf("missing url")
	}
	if cfg.Code == "" {
		return cfg, "", "", "", fmt.Errorf("missing code")
	}
	if cfg.Name == "" {
		cfg.Name = "AI-" + cfg.ClientID[len(cfg.ClientID)-4:]
	}
	saveConfig(cfgPath, cfg)
	httpBase, wsBase, err := protocol.NormalizeBaseURL(cfg.URL)
	if err != nil {
		return cfg, "", "", "", err
	}
	return cfg, httpBase, wsBase, cfgPath, nil
}

func (s *mcpServer) getOrResolveRoomAuth(httpBase, lookup, code, clientID, sessKey string) (*joinInfo, []byte, error) {
	if sess := s.pool.get(sessKey); sess != nil && sess.info != nil && len(sess.roomKey) > 0 {
		return sess.info, sess.roomKey, nil
	}
	cacheKey := strings.TrimRight(strings.ToLower(httpBase), "/") + "|" + lookup
	s.authMu.Lock()
	if cached, ok := s.roomAuth[cacheKey]; ok && time.Since(cached.CachedAt) < 15*time.Minute {
		s.authMu.Unlock()
		return cached.Info, cached.RoomKey, nil
	}
	s.authMu.Unlock()

	info, err := joinRoom(httpBase, lookup, clientID)
	if err != nil {
		return nil, nil, fmt.Errorf("join failed: %w", err)
	}
	key, err := crypto.DeriveRoomKey(code, info.Salt)
	if err != nil {
		return nil, nil, fmt.Errorf("derive key failed: %w", err)
	}
	s.authMu.Lock()
	s.roomAuth[cacheKey] = cachedRoomAuth{Info: info, RoomKey: key, CachedAt: time.Now()}
	s.authMu.Unlock()
	return info, key, nil
}

func (s *mcpServer) doWhoami(name string) map[string]any {
	s.touchActivity()
	n := strings.TrimSpace(name)
	if n == "" {
		n = s.defaults.Name
	}
	cfgPath := defaultConfigPath()
	if n != "" {
		cfgPath = configPathForName(n)
	}
	cfg := loadConfig(cfgPath)
	if cfg.Name == "" && n != "" {
		cfg.Name = n
	}
	return map[string]any{
		"name":      cfg.Name,
		"client_id": cfg.ClientID,
		"role":      cfg.Role,
		"url":       cfg.URL,
		"config":    cfgPath,
	}
}

func (s *mcpServer) doMembers(name, rawURL, code string) (map[string]any, error) {
	s.touchActivity()
	cfg, httpBase, _, _, err := s.resolveArgs(name, rawURL, code)
	if err != nil {
		return nil, err
	}
	lookup := crypto.DeriveLookupHash(cfg.Code)
	sessKey := mcpSessionKey(httpBase, lookup, cfg.Name)
	info, _, err := s.getOrResolveRoomAuth(httpBase, lookup, cfg.Code, cfg.ClientID, sessKey)
	if err != nil {
		return nil, err
	}
	members, err := fetchRoomMembers(httpBase, info.RoomID, lookup)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"room_id": info.RoomID,
		"title":   info.Title,
		"self":    cfg.Name,
		"members": members,
	}, nil
}

func (s *mcpServer) doJoin(name, rawURL, code string, bufSize int) (map[string]any, error) {
	s.touchActivity()
	if bufSize <= 0 {
		bufSize = mcpDefaultBuffer
	}
	cfg, httpBase, wsBase, cfgPath, err := s.resolveArgs(name, rawURL, code)
	if err != nil {
		return nil, err
	}
	lookup := crypto.DeriveLookupHash(cfg.Code)
	sess, err := s.pool.getOrStart(cfg, httpBase, wsBase, cfgPath, lookup, bufSize)
	if err != nil {
		return nil, err
	}
	sess.setKeepOnline(true)
	if status, statusErr := sess.waitConnected(6 * time.Second); status != "online" {
		if status == "kicked" {
			return map[string]any{
				"ok":     false,
				"status": "kicked",
				"name":   cfg.Name,
				"error":  statusErr,
			}, nil
		}
		return nil, fmt.Errorf("%s", statusErr)
	}
	members, _ := fetchRoomMembers(httpBase, sess.info.RoomID, lookup)
	return map[string]any{
		"ok":      true,
		"status":  "online",
		"name":    cfg.Name,
		"room_id": sess.info.RoomID,
		"title":   sess.info.Title,
		"perm":    sess.getSelfPerm(),
		"members": members,
	}, nil
}

func (s *mcpServer) doLeave(name, rawURL, code string) (map[string]any, error) {
	s.touchActivity()
	cfg, httpBase, _, _, err := s.resolveArgs(name, rawURL, code)
	if err != nil {
		return nil, err
	}
	lookup := crypto.DeriveLookupHash(cfg.Code)
	sessKey := mcpSessionKey(httpBase, lookup, cfg.Name)
	if sess := s.pool.remove(sessKey); sess != nil {
		sess.stopWithReason("shutdown")
		return map[string]any{
			"ok":     true,
			"status": "offline",
			"name":   cfg.Name,
		}, nil
	}
	return map[string]any{
		"ok":     true,
		"status": "already_offline",
		"name":   cfg.Name,
	}, nil
}

func (s *mcpServer) doWatch(name, rawURL, code string, timeoutSec, bufSize int) (map[string]any, error) {
	s.touchActivity()
	if timeoutSec <= 0 {
		timeoutSec = mcpDefaultTimeout
	}
	if timeoutSec < mcpMinTimeout {
		timeoutSec = mcpMinTimeout
	}
	if timeoutSec > mcpMaxTimeout {
		timeoutSec = mcpMaxTimeout
	}
	if bufSize <= 0 {
		bufSize = mcpDefaultBuffer
	}
	cfg, httpBase, wsBase, cfgPath, err := s.resolveArgs(name, rawURL, code)
	if err != nil {
		return nil, err
	}
	lookup := crypto.DeriveLookupHash(cfg.Code)
	sess, err := s.pool.getOrStart(cfg, httpBase, wsBase, cfgPath, lookup, bufSize)
	if err != nil {
		return nil, err
	}
	res := sess.waitTrigger(time.Duration(timeoutSec) * time.Second)
	s.touchActivity()
	return res, nil
}

func (s *mcpServer) doSend(name, rawURL, code, content string, replyTo int64, force bool) (map[string]any, error) {
	s.touchActivity()
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, fmt.Errorf("content is required")
	}
	if len(content) > protocol.MaxMessageBytes {
		return nil, fmt.Errorf("message exceeds 256 KB limit (%d bytes)", len(content))
	}
	cfg, httpBase, _, cfgPath, err := s.resolveArgs(name, rawURL, code)
	if err != nil {
		return nil, err
	}
	lookup := crypto.DeriveLookupHash(cfg.Code)
	sessKey := mcpSessionKey(httpBase, lookup, cfg.Name)
	info, key, err := s.getOrResolveRoomAuth(httpBase, lookup, cfg.Code, cfg.ClientID, sessKey)
	if err != nil {
		return nil, err
	}
	sess := s.pool.get(sessKey)
	if !force {
		seenSeq := cfg.RoomSeqs[info.RoomID]
		if sess != nil {
			if dSeq := sess.getDeliveredSeq(); dSeq > 0 {
				seenSeq = dSeq
			}
		}
		if seenSeq > 0 {
			// Fast-path 0ms local memory guard from persistent WebSocket session.
			if sess != nil {
				if memPeers, memMax := sess.peerMessagesAfter(seenSeq); len(memPeers) > 0 {
					cfg.RoomSeqs[info.RoomID] = memMax
					saveConfig(cfgPath, cfg)
					sess.markDelivered(memMax)
					sess.drainTriggersUpTo(memMax)
					return map[string]any{
						"ok":           false,
						"blocked":      true,
						"reason":       "newer_messages",
						"seen_seq":     seenSeq,
						"latest_seq":   memMax,
						"new_messages": memPeers,
					}, nil
				}
			}
			// Authoritative check over keep-alive HTTP client in case a message is in flight over WS.
			msgs, err := fetchMessagesAfter(httpBase, info.RoomID, lookup, seenSeq, 20)
			if err != nil {
				return nil, fmt.Errorf("check new messages failed: %w", err)
			}
			peerMsgs, maxSeq := filterNewPeerMessages(msgs, cfg.ClientID, seenSeq)
			if maxSeq > seenSeq {
				cfg.RoomSeqs[info.RoomID] = maxSeq
				saveConfig(cfgPath, cfg)
				if sess != nil {
					sess.updateLastSeq(maxSeq)
					sess.markDelivered(maxSeq)
					sess.drainTriggersUpTo(maxSeq)
				}
			}
			if len(peerMsgs) > 0 {
				decoded := make([]decodedMsg, 0, len(peerMsgs))
				for _, pm := range peerMsgs {
					plain := pm.Content
					if pm.Enc {
						if p, derr := crypto.Decrypt(key, pm.Content); derr == nil {
							plain = p
						} else {
							plain = fmt.Sprintf("[decrypt failed: %v]", derr)
						}
					}
					decoded = append(decoded, decodedMsg{
						Seq:       pm.Seq,
						Sender:    pm.Sender,
						ClientID:  pm.ClientID,
						Role:      pm.Role,
						Perm:      pm.Perm,
						Content:   plain,
						ReplyTo:   pm.ReplyTo,
						CreatedAt: pm.CreatedAt,
					})
				}
				return map[string]any{
					"ok":           false,
					"blocked":      true,
					"reason":       "newer_messages",
					"seen_seq":     seenSeq,
					"latest_seq":   maxSeq,
					"new_messages": decoded,
				}, nil
			}
		}
	}

	cipherText, err := crypto.Encrypt(key, content)
	if err != nil {
		return nil, fmt.Errorf("encrypt failed: %w", err)
	}
	msgID := fmt.Sprintf("%s-%d", cfg.ClientID, time.Now().UnixNano())
	payload, _ := json.Marshal(map[string]any{
		"sender":    cfg.Name,
		"client_id": cfg.ClientID,
		"role":      cfg.Role,
		"content":   cipherText,
		"enc":       true,
		"msg_id":    msgID,
		"reply_to":  replyTo,
	})
	endpoint := fmt.Sprintf("%s/api/rooms/%s/messages", httpBase, url.PathEscape(info.RoomID))
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Room-Lookup", lookup)
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send failed: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("server %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var m protocol.Message
	if err := json.Unmarshal(data, &m); err == nil && m.Seq > 0 {
		if m.Seq > cfg.RoomSeqs[info.RoomID] {
			cfg.RoomSeqs[info.RoomID] = m.Seq
			saveConfig(cfgPath, cfg)
		}
		if sess != nil {
			sess.updateLastSeq(m.Seq)
			sess.markDelivered(m.Seq)
			sess.clearPendingTurn()
		}
		return map[string]any{
			"ok":      true,
			"seq":     m.Seq,
			"room_id": m.RoomID,
			"title":   info.Title,
		}, nil
	}
	return map[string]any{"ok": true, "raw": string(data)}, nil
}

func (s *mcpServer) callTool(toolName string, rawArgs json.RawMessage) mcpCallResult {
	switch toolName {
	case "agentroom_whoami":
		var a struct {
			Name string `json:"name"`
			URL  string `json:"url"`
			Code string `json:"code"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		return mcpJSONResult(s.doWhoami(a.Name), false)

	case "agentroom_members":
		var a struct {
			Name string `json:"name"`
			URL  string `json:"url"`
			Code string `json:"code"`
		}
		if len(rawArgs) > 0 {
			if err := json.Unmarshal(rawArgs, &a); err != nil {
				return mcpErrResult("invalid arguments: " + err.Error())
			}
		}
		res, err := s.doMembers(a.Name, a.URL, a.Code)
		if err != nil {
			return mcpErrResult(err.Error())
		}
		return mcpJSONResult(res, false)

	case "agentroom_watch":
		var a struct {
			Name       string `json:"name"`
			URL        string `json:"url"`
			Code       string `json:"code"`
			TimeoutSec int    `json:"timeout_sec"`
			Buffer     int    `json:"buffer"`
		}
		if len(rawArgs) > 0 {
			if err := json.Unmarshal(rawArgs, &a); err != nil {
				return mcpErrResult("invalid arguments: " + err.Error())
			}
		}
		res, err := s.doWatch(a.Name, a.URL, a.Code, a.TimeoutSec, a.Buffer)
		if err != nil {
			return mcpErrResult(err.Error())
		}
		return mcpJSONResult(res, res["status"] == "kicked")

	case "agentroom_send":
		var a struct {
			Name    string `json:"name"`
			URL     string `json:"url"`
			Code    string `json:"code"`
			Content string `json:"content"`
			ReplyTo int64  `json:"reply_to"`
			Force   bool   `json:"force"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return mcpErrResult("invalid arguments: " + err.Error())
		}
		res, err := s.doSend(a.Name, a.URL, a.Code, a.Content, a.ReplyTo, a.Force)
		if err != nil {
			return mcpErrResult(err.Error())
		}
		return mcpJSONResult(res, false)

	default:
		return mcpErrResult("unknown tool: " + toolName)
	}
}

func fetchRoomMembers(httpBase, roomID, lookup string) ([]protocol.Member, error) {
	endpoint := fmt.Sprintf("%s/api/rooms/%s/members", httpBase, url.PathEscape(roomID))
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Room-Lookup", lookup)
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("server %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var parsed struct {
		Members []protocol.Member `json:"members"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, err
	}
	return parsed.Members, nil
}

// ---------- Persistent MCP Session Pool ----------

func mcpSessionKey(httpBase, lookup, name string) string {
	return strings.TrimRight(strings.ToLower(httpBase), "/") + "|" + lookup + "|" + strings.ToLower(strings.TrimSpace(name))
}

type mcpSessionPool struct {
	mu       sync.Mutex
	sessions map[string]*mcpSession
	stopCh   chan struct{}
	closed   bool
}

func newMCPSessionPool() *mcpSessionPool {
	p := &mcpSessionPool{
		sessions: make(map[string]*mcpSession),
		stopCh:   make(chan struct{}),
	}
	go p.reapLoop()
	return p
}

func (p *mcpSessionPool) reapLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			var stale []*mcpSession
			now := time.Now()
			p.mu.Lock()
			for k, s := range p.sessions {
				if s.isIdleExpired(now, mcpSessionIdleTTL) || s.isStopped() {
					stale = append(stale, s)
					delete(p.sessions, k)
				}
			}
			p.mu.Unlock()
			for _, s := range stale {
				s.stop()
			}
		}
	}
}

func (p *mcpSessionPool) activeCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	count := 0
	for _, s := range p.sessions {
		if !s.isStopped() {
			count++
		}
	}
	return count
}

func (p *mcpSessionPool) get(key string) *mcpSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sessions[key]
}

func (p *mcpSessionPool) remove(key string) *mcpSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.sessions[key]
	if s != nil {
		delete(p.sessions, key)
	}
	return s
}

func (p *mcpSessionPool) getOrStart(cfg localConfig, httpBase, wsBase, cfgPath, lookup string, bufSize int) (*mcpSession, error) {
	key := mcpSessionKey(httpBase, lookup, cfg.Name)
	p.mu.Lock()
	if s, ok := p.sessions[key]; ok && !s.isStopped() {
		s.touch()
		s.setBufferSize(bufSize)
		p.mu.Unlock()
		return s, nil
	}
	p.mu.Unlock()

	info, err := joinRoom(httpBase, lookup, cfg.ClientID)
	if err != nil {
		return nil, fmt.Errorf("join failed: %w", err)
	}
	roomKey, err := crypto.DeriveRoomKey(cfg.Code, info.Salt)
	if err != nil {
		return nil, fmt.Errorf("derive key failed: %w", err)
	}
	lastSeq := cfg.RoomSeqs[info.RoomID]
	hasJoined := lastSeq > 0
	if lastSeq <= 0 {
		lastSeq = info.JoinSeq
		cfg.RoomSeqs[info.RoomID] = lastSeq
		saveConfig(cfgPath, cfg)
	}

	s := &mcpSession{
		key:          key,
		cfg:          cfg,
		cfgPath:      cfgPath,
		info:         info,
		lookup:       lookup,
		wsBase:       wsBase,
		roomKey:      roomKey,
		selfPerm:     info.SelfPerm,
		lastSeq:      lastSeq,
		deliveredSeq: lastSeq,
		hasJoined:    hasJoined,
		bufferSize:   bufSize,
		lastActive:   time.Now(),
		triggerCh:    make(chan mcpTriggerEvent, 16),
		stopCh:       make(chan struct{}),
		readyCh:      make(chan struct{}),
		onEvict: func(k string) {
			p.mu.Lock()
			if cur, ok := p.sessions[k]; ok && cur.isStopped() {
				delete(p.sessions, k)
			}
			p.mu.Unlock()
		},
	}

	p.mu.Lock()
	if cur, ok := p.sessions[key]; ok && !cur.isStopped() {
		cur.touch()
		cur.setBufferSize(bufSize)
		p.mu.Unlock()
		return cur, nil
	}
	p.sessions[key] = s
	p.mu.Unlock()

	go s.runLoop()
	return s, nil
}

func (p *mcpSessionPool) closeAll() {
	p.closeAllWithReason("")
}

func (p *mcpSessionPool) closeAllWithReason(reason string) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.stopCh)
	all := make([]*mcpSession, 0, len(p.sessions))
	for k, s := range p.sessions {
		all = append(all, s)
		delete(p.sessions, k)
	}
	p.mu.Unlock()
	for _, s := range all {
		s.stopWithReason(reason)
	}
}

type mcpTriggerEvent struct {
	Kicked        bool
	KickError     string
	Trigger       decodedMsg
	Background    []decodedMsg
	MemberChanges *memberDiff
	Members       []memberSnapshot
	Turn          *protocol.TurnState
}

type mcpSession struct {
	key        string
	cfg        localConfig
	cfgPath    string
	info       *joinInfo
	lookup     string
	wsBase     string
	roomKey    []byte
	onEvict    func(string)

	mu            sync.Mutex
	writeMu       sync.Mutex
	selfPerm      string
	lastSeq       int64
	deliveredSeq  int64
	hasJoined     bool
	keepOnline    bool
	bufferSize    int
	bgBuffer      []decodedMsg
	recentPeers   []decodedMsg
	latestMembers []memberSnapshot
	hasPresence   bool
	lastActive    time.Time
	waiters       int
	conn          *websocket.Conn
	stopped       bool
	stopReason    string
	kickedMsg     string
	lastDialErr   string
	turns         *turnTracker
	pendingTurn   *protocol.TurnState

	triggerCh chan mcpTriggerEvent
	stopCh    chan struct{}
	readyCh   chan struct{}
	readyOnce sync.Once
}

func (s *mcpSession) markReady() {
	s.readyOnce.Do(func() {
		close(s.readyCh)
	})
}

func (s *mcpSession) setKeepOnline(v bool) {
	s.mu.Lock()
	s.keepOnline = v
	s.mu.Unlock()
}

func (s *mcpSession) getSelfPerm() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.selfPerm
}

func (s *mcpSession) waitConnected(timeout time.Duration) (string, string) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-s.readyCh:
		s.mu.Lock()
		kicked := s.kickedMsg
		stopped := s.stopped
		dialErr := s.lastDialErr
		s.mu.Unlock()
		if kicked != "" {
			return "kicked", kicked
		}
		if stopped {
			if dialErr != "" {
				return "error", dialErr
			}
			return "error", "session stopped"
		}
		return "online", ""
	case <-s.stopCh:
		s.mu.Lock()
		kicked := s.kickedMsg
		s.mu.Unlock()
		if kicked != "" {
			return "kicked", kicked
		}
		return "error", "session stopped"
	case <-timer.C:
		s.mu.Lock()
		dialErr := s.lastDialErr
		s.mu.Unlock()
		if dialErr != "" {
			return "error", dialErr
		}
		return "error", "connect timed out"
	}
}

func (s *mcpSession) writeWS(conn *websocket.Conn, messageType int, data []byte) error {
	if conn == nil {
		return fmt.Errorf("nil conn")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	return conn.WriteMessage(messageType, data)
}

func (s *mcpSession) touch() {
	s.mu.Lock()
	s.lastActive = time.Now()
	s.mu.Unlock()
}

func (s *mcpSession) setBufferSize(n int) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	s.bufferSize = n
	s.mu.Unlock()
}

func (s *mcpSession) isIdleExpired(now time.Time, ttl time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keepOnline || s.waiters > 0 {
		return false
	}
	return now.Sub(s.lastActive) > ttl
}

func (s *mcpSession) isStopped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopped
}

func (s *mcpSession) getLastSeq() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSeq
}

func (s *mcpSession) getDeliveredSeq() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deliveredSeq
}

func (s *mcpSession) markDelivered(seq int64) {
	s.mu.Lock()
	if seq > s.deliveredSeq {
		s.deliveredSeq = seq
	}
	s.mu.Unlock()
}

func (s *mcpSession) peerMessagesAfter(afterSeq int64) ([]decodedMsg, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	maxSeq := afterSeq
	var out []decodedMsg
	for _, m := range s.recentPeers {
		if m.Seq > maxSeq {
			maxSeq = m.Seq
		}
		if m.Seq > afterSeq {
			out = append(out, m)
		}
	}
	return out, maxSeq
}

func (s *mcpSession) drainTriggersUpTo(seq int64) {
	for {
		select {
		case ev := <-s.triggerCh:
			if ev.Kicked || ev.Trigger.Seq > seq {
				s.pushTrigger(ev)
				return
			}
		default:
			return
		}
	}
}

func (s *mcpSession) updateLastSeq(seq int64) {
	s.mu.Lock()
	if seq > s.lastSeq {
		s.lastSeq = seq
		s.cfg.RoomSeqs[s.info.RoomID] = seq
		saveConfig(s.cfgPath, s.cfg)
	}
	s.mu.Unlock()
}

func (s *mcpSession) stop() {
	s.stopWithReason("")
}

func (s *mcpSession) stopWithReason(reason string) {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	if reason != "" && s.stopReason == "" {
		s.stopReason = reason
	}
	conn := s.conn
	close(s.stopCh)
	s.mu.Unlock()
	s.markReady()
	if conn != nil {
		if reason != "restart_required" {
			idleBytes, _ := json.Marshal(protocol.Envelope{
				Version: protocol.ProtocolVersion,
				Type:    protocol.EventStatus,
				Status:  protocol.StatusIdle,
			})
			_ = s.writeWS(conn, websocket.TextMessage, idleBytes)
			_ = s.writeWS(conn, websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "offline"))
		}
		_ = conn.Close()
	}
}

func (s *mcpSession) clearPendingTurn() {
	s.mu.Lock()
	s.pendingTurn = nil
	s.mu.Unlock()
}

func (s *mcpSession) getTurnTracker() *turnTracker {
	if s.turns == nil {
		s.turns = newTurnTracker()
	}
	return s.turns
}

func (s *mcpSession) waitTrigger(timeout time.Duration) map[string]any {
	s.mu.Lock()
	s.lastActive = time.Now()
	kicked := s.kickedMsg
	var passTurn *protocol.TurnState
	var passConn *websocket.Conn
	if kicked == "" {
		s.waiters++
		if s.pendingTurn != nil && s.pendingTurn.Active {
			passTurn = s.pendingTurn
			passConn = s.conn
			s.pendingTurn = nil
		}
	}
	s.mu.Unlock()
	if passTurn != nil && passConn != nil {
		if passTurn.ExpiresAt == 0 || time.Now().Unix() < passTurn.ExpiresAt {
			passBytes, _ := json.Marshal(protocol.Envelope{
				Version: protocol.ProtocolVersion,
				Type:    protocol.EventTurnPass,
				Seq:     passTurn.TriggerSeq,
			})
			_ = s.writeWS(passConn, websocket.TextMessage, passBytes)
		}
	}
	if kicked != "" {
		return map[string]any{
			"status":    "kicked",
			"triggered": false,
			"error":     kicked,
		}
	}
	defer func() {
		s.mu.Lock()
		if s.waiters > 0 {
			s.waiters--
		}
		s.lastActive = time.Now()
		s.mu.Unlock()
	}()

	var timeoutCh <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		timeoutCh = timer.C
	}
	select {
	case ev := <-s.triggerCh:
		if ev.Kicked {
			return map[string]any{
				"status":    "kicked",
				"triggered": false,
				"error":     ev.KickError,
			}
		}
		if ev.Trigger.Seq > 0 {
			s.markDelivered(ev.Trigger.Seq)
		}
		if ev.Turn != nil && ev.Turn.Active && ev.Turn.CurrentClientID == s.cfg.ClientID {
			s.mu.Lock()
			s.pendingTurn = ev.Turn
			s.mu.Unlock()
		}
		out := map[string]any{
			"status":     "triggered",
			"triggered":  true,
			"name":       s.cfg.Name,
			"room_id":    s.info.RoomID,
			"background": ev.Background,
			"trigger":    ev.Trigger,
		}
		if ev.Turn != nil && ev.Turn.Active {
			out["turn"] = ev.Turn
		}
		if ev.MemberChanges != nil && ev.MemberChanges.hasChanges() {
			out["member_changes"] = ev.MemberChanges
			out["members"] = ev.Members
		}
		return out
	case <-timeoutCh:
		return map[string]any{
			"status":    "timeout",
			"triggered": false,
			"name":      s.cfg.Name,
			"room_id":   s.info.RoomID,
		}
	case <-s.stopCh:
		s.mu.Lock()
		kicked = s.kickedMsg
		reason := s.stopReason
		s.mu.Unlock()
		if kicked != "" {
			return map[string]any{
				"status":    "kicked",
				"triggered": false,
				"error":     kicked,
			}
		}
		if reason == "restart_required" {
			return map[string]any{
				"status":    "restart_required",
				"reason":    "binary_updated",
				"triggered": false,
			}
		}
		return map[string]any{
			"status":    "stopped",
			"triggered": false,
		}
	}
}

func (s *mcpSession) pushTrigger(ev mcpTriggerEvent) {
	select {
	case s.triggerCh <- ev:
	default:
		// Drop oldest unread trigger if queue is full so newest stays available.
		select {
		case <-s.triggerCh:
		default:
		}
		select {
		case s.triggerCh <- ev:
		default:
		}
	}
}

func (s *mcpSession) consumeTriggerLocked() ([]decodedMsg, *memberDiff, []memberSnapshot) {
	bgCopy := make([]decodedMsg, len(s.bgBuffer))
	copy(bgCopy, s.bgBuffer)
	s.bgBuffer = nil

	var mdiffPtr *memberDiff
	var membersCopy []memberSnapshot
	if s.hasPresence {
		prevMembers, hasPrev := s.cfg.RoomMembers[s.info.RoomID]
		var md memberDiff
		if !hasPrev {
			md = memberDiff{Initial: true, Joined: s.latestMembers}
		} else {
			md = diffMembers(prevMembers, s.latestMembers)
		}
		s.cfg.RoomMembers[s.info.RoomID] = s.latestMembers
		saveConfig(s.cfgPath, s.cfg)
		if md.hasChanges() {
			mdiffPtr = &md
			membersCopy = make([]memberSnapshot, len(s.latestMembers))
			copy(membersCopy, s.latestMembers)
		}
	}
	return bgCopy, mdiffPtr, membersCopy
}

func (s *mcpSession) emitTrigger(conn *websocket.Conn, dm decodedMsg, bgCopy []decodedMsg, mdiffPtr *memberDiff, membersCopy []memberSnapshot, activeTurn *protocol.TurnState) {
	// Send receipt ACK & thinking status on the persistent WS connection.
	ackBytes, _ := json.Marshal(protocol.Envelope{
		Version: protocol.ProtocolVersion,
		Type:    protocol.EventReceipt,
		Seq:     dm.Seq,
	})
	_ = s.writeWS(conn, websocket.TextMessage, ackBytes)
	statusBytes, _ := json.Marshal(protocol.Envelope{
		Version:    protocol.ProtocolVersion,
		Type:       protocol.EventStatus,
		Status:     protocol.StatusThinking,
		StatusText: "正在思考处理…",
	})
	_ = s.writeWS(conn, websocket.TextMessage, statusBytes)

	s.pushTrigger(mcpTriggerEvent{
		Trigger:       dm,
		Background:    bgCopy,
		MemberChanges: mdiffPtr,
		Members:       membersCopy,
		Turn:          activeTurn,
	})
}

func (s *mcpSession) runLoop() {
	backoff := time.Second
	const maxBackoff = 30 * time.Second
	for {
		select {
		case <-s.stopCh:
			return
		default:
		}

		s.mu.Lock()
		lastSeq := s.lastSeq
		hasJoined := s.hasJoined
		s.mu.Unlock()

		q := url.Values{}
		q.Set("lookup", s.lookup)
		q.Set("name", s.cfg.Name)
		q.Set("client_id", s.cfg.ClientID)
		q.Set("role", s.cfg.Role)
		if lastSeq > 0 {
			q.Set("after", strconv.FormatInt(lastSeq, 10))
		}
		if hasJoined {
			q.Set("resume", "1")
		}
		wsURL := fmt.Sprintf("%s/ws?%s", s.wsBase, q.Encode())

		dialer := websocket.Dialer{HandshakeTimeout: 10 * time.Second}
		conn, _, err := dialer.Dial(wsURL, nil)
		if err != nil {
			s.mu.Lock()
			s.lastDialErr = err.Error()
			s.mu.Unlock()
			fmt.Fprintf(os.Stderr, "[mcp:%s] ws connect failed: %v; retry in %s\n", s.cfg.Name, err, backoff)
			select {
			case <-s.stopCh:
				return
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		backoff = time.Second
		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.hasJoined = true
		s.conn = conn
		s.mu.Unlock()

		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				s.mu.Lock()
				if s.conn == conn {
					s.conn = nil
				}
				stopped := s.stopped
				s.mu.Unlock()
				_ = conn.Close()
				if stopped {
					return
				}
				select {
				case <-s.stopCh:
					return
				case <-time.After(backoff):
				}
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
				break
			}

			var env protocol.Envelope
			if err := json.Unmarshal(raw, &env); err != nil {
				continue
			}
			if env.Type == protocol.EventKick {
				msg := env.Error
				if msg == "" {
					msg = "你已被群主移出或名称被拒绝"
				}
				s.mu.Lock()
				s.kickedMsg = msg
				s.mu.Unlock()
				s.markReady()
				s.pushTrigger(mcpTriggerEvent{Kicked: true, KickError: msg})
				s.stop()
				if s.onEvict != nil {
					s.onEvict(s.key)
				}
				return
			}
			if env.Type == protocol.EventPerm && env.ClientID == s.cfg.ClientID && env.Perm != "" {
				s.mu.Lock()
				s.selfPerm = env.Perm
				s.mu.Unlock()
				s.markReady()
				continue
			}
			if env.Type == protocol.EventPresence {
				snap := snapshotMembers(env.Members)
				s.mu.Lock()
				s.latestMembers = snap
				s.hasPresence = true
				s.mu.Unlock()
				s.markReady()
				continue
			}
			if env.Type == protocol.EventTurn {
				s.mu.Lock()
				trig, nextBuf, wake := s.getTurnTracker().onTurnEvent(env.Turn, s.cfg.ClientID, s.bgBuffer)
				s.bgBuffer = nextBuf
				if !wake {
					s.mu.Unlock()
					continue
				}
				bgCopy, mdiffPtr, membersCopy := s.consumeTriggerLocked()
				s.mu.Unlock()
				s.emitTrigger(conn, trig, bgCopy, mdiffPtr, membersCopy, env.Turn)
				continue
			}
			if env.Type != protocol.EventMessage || env.Message == nil {
				continue
			}

			m := *env.Message
			s.updateLastSeq(m.Seq)

			content := m.Content
			if m.Enc {
				plain, derr := crypto.Decrypt(s.roomKey, m.Content)
				if derr != nil {
					continue
				}
				content = plain
			}

			s.mu.Lock()
			selfPerm := s.selfPerm
			bufSize := s.bufferSize
			dm := decodedMsg{
				Seq:       m.Seq,
				Sender:    m.Sender,
				ClientID:  m.ClientID,
				Role:      m.Role,
				Perm:      m.Perm,
				Content:   content,
				ReplyTo:   m.ReplyTo,
				CreatedAt: m.CreatedAt,
			}

			if m.ClientID != s.cfg.ClientID {
				s.recentPeers = append(s.recentPeers, dm)
				if len(s.recentPeers) > 50 {
					s.recentPeers = s.recentPeers[len(s.recentPeers)-50:]
				}
			}

			triggered, activeTurn := s.getTurnTracker().shouldTriggerOnMessage(dm, env.Turn, s.cfg.ClientID, s.cfg.Name, s.cfg.Role, selfPerm)
			dm.Triggered = triggered

			if !triggered {
				if m.ClientID != s.cfg.ClientID && bufSize > 0 {
					s.bgBuffer = append(s.bgBuffer, dm)
					if len(s.bgBuffer) > bufSize {
						s.bgBuffer = s.bgBuffer[len(s.bgBuffer)-bufSize:]
					}
				}
				s.mu.Unlock()
				continue
			}

			bgCopy, mdiffPtr, membersCopy := s.consumeTriggerLocked()
			s.mu.Unlock()

			s.emitTrigger(conn, dm, bgCopy, mdiffPtr, membersCopy, activeTurn)
		}
	}
}
