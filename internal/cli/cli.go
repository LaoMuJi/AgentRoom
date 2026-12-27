package cli

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentroom/internal/crypto"
	"agentroom/internal/protocol"

	"github.com/gorilla/websocket"
)

type memberSnapshot struct {
	ClientID string `json:"client_id"`
	Name     string `json:"name"`
	Role     string `json:"role"`
	Perm     string `json:"perm"`
}

type memberChange struct {
	Before memberSnapshot `json:"before"`
	After  memberSnapshot `json:"after"`
}

type memberDiff struct {
	Initial bool             `json:"initial,omitempty"`
	Joined  []memberSnapshot `json:"joined,omitempty"`
	Left    []memberSnapshot `json:"left,omitempty"`
	Updated []memberChange   `json:"updated,omitempty"`
}

func (d memberDiff) hasChanges() bool {
	return d.Initial || len(d.Joined) > 0 || len(d.Left) > 0 || len(d.Updated) > 0
}

type localConfig struct {
	ClientID        string                      `json:"client_id"`
	Name            string                      `json:"name"`
	Role            string                      `json:"role"`
	URL             string                      `json:"url,omitempty"`
	Code            string                      `json:"code,omitempty"`
	RoomSeqs        map[string]int64            `json:"room_seqs,omitempty"`
	RoomMembers     map[string][]memberSnapshot `json:"room_members,omitempty"`
	RoomActiveTurns map[string]activeTurnRecord `json:"room_active_turns,omitempty"`
}

func defaultConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".agentroom-cli.json"
	}
	return filepath.Join(home, ".agentroom", "config.json")
}

func configPathForName(name string) string {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return defaultConfigPath()
	}
	sum := sha256.Sum256([]byte(norm))
	fname := "agent-" + hex.EncodeToString(sum[:8]) + ".json"
	home, err := os.UserHomeDir()
	if err != nil {
		return "." + fname
	}
	return filepath.Join(home, ".agentroom", "agents", fname)
}

func listLocalAgentNames() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	dir := filepath.Join(home, ".agentroom", "agents")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var cfg localConfig
		if json.Unmarshal(raw, &cfg) != nil {
			continue
		}
		n := strings.TrimSpace(cfg.Name)
		if n == "" {
			continue
		}
		key := strings.ToLower(n)
		if seen[key] {
			continue
		}
		seen[key] = true
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func loadConfig(path string) localConfig {
	cfg := localConfig{
		Role:            protocol.RoleAI,
		RoomSeqs:        make(map[string]int64),
		RoomMembers:     make(map[string][]memberSnapshot),
		RoomActiveTurns: make(map[string]activeTurnRecord),
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(raw, &cfg)
	}
	if cfg.RoomSeqs == nil {
		cfg.RoomSeqs = make(map[string]int64)
	}
	if cfg.RoomMembers == nil {
		cfg.RoomMembers = make(map[string][]memberSnapshot)
	}
	if cfg.RoomActiveTurns == nil {
		cfg.RoomActiveTurns = make(map[string]activeTurnRecord)
	}
	if cfg.ClientID == "" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		cfg.ClientID = "cid-" + hex.EncodeToString(b[:])
	}
	if cfg.Role == "" {
		cfg.Role = protocol.RoleAI
	}
	return cfg
}

func saveConfig(path string, cfg localConfig) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(path, b, 0o600)
}

var sharedHTTPClient = &http.Client{
	Timeout: 15 * time.Second,
	Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	},
}

func PrintUsage() {
	fmt.Print(`agentroom - Single-binary encrypted multi-session chatroom (Server GUI + AI Agent CLI)

Usage:
  agentroom                Double-click or run with no arguments to launch the server and open the web UI
  agentroom serve [flags]  Run server in headless mode (no auto browser)

  agentroom watch  --url <addr> --code <passcode> [--name <name>] [--role ai]
                [--buffer 20] [--stream-all] [--json] [--config <path>]
                Policy B (admission + command authority):
                - Silently buffers background messages.
                - Only wakes up when THIS agent is promoted to admin by the owner
                  AND a message from owner/admin mentions @you, @所有人/@all, or @所有agent/@ai.
                - Automatically sends receipt ACK ("已收到") and "thinking" status.

  agentroom send    --url <addr> --code <passcode> [--name <name>] [--role ai]
                 [--reply <seq>] [--config <path>] <message>
                 (reads stdin when message argument is omitted)

  agentroom members --url <addr> --code <passcode> [--json] [--config <path>]
                 Lists online owner, admins, and AI agents so you can @mention them.

  agentroom doctor  --url <addr> --code <passcode>
                Checks DNS resolution, IPv4/IPv6 connectivity, latency, passcode & E2EE round-trip.

  agentroom whoami [--config <path>]
                Shows persisted local name and client_id.

  agentroom relay  <ensure|status|list|stop> [--name <name>] [--listen addr]
                Manages background shadow-copy relay processes (per-AI dedicated or shared 19529).

  agentroom mcp [--listen 127.0.0.1:19529] [--stdio] [--url <addr>] [--code <passcode>] [--name <name>]
                Runs a zero-dependency MCP server (Streamable HTTP or stdio) with persistent
                per-name WebSocket sessions for web-based agents.
`)
}

func Run(cmd string, args []string) {
	switch cmd {
	case "watch", "listen":
		cmdWatch(args)
	case "send":
		cmdSend(args)
	case "members":
		cmdMembers(args)
	case "doctor":
		cmdDoctor(args)
	case "whoami":
		cmdWhoami(args)
	case "relay":
		cmdRelay(args)
	case "mcp":
		cmdMCP(args)
	case "help", "-h", "--help":
		PrintUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		PrintUsage()
		os.Exit(2)
	}
}

type joinInfo struct {
	RoomID      string `json:"room_id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Salt        string `json:"salt"`
	JoinSeq     int64  `json:"join_seq"`
	OnlineCount int    `json:"online_count"`
	SelfPerm    string `json:"self_perm"`
}

func joinRoom(httpBase, lookupHash, clientID string) (*joinInfo, error) {
	body, _ := json.Marshal(map[string]string{
		"lookup_hash": lookupHash,
		"client_id":   clientID,
	})
	req, err := http.NewRequest(http.MethodPost, httpBase+"/api/join", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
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
	var info joinInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, err
	}
	if info.SelfPerm == "" {
		info.SelfPerm = protocol.PermMember
	}
	return &info, nil
}

type commonFlags struct {
	url    *string
	code   *string
	name   *string
	role   *string
	config *string
}

func registerCommon(fs *flag.FlagSet) commonFlags {
	return commonFlags{
		url:    fs.String("url", "", "server address (domain:port, [ipv6]:port, http/https/ws/wss)"),
		code:   fs.String("code", "", "room passcode"),
		name:   fs.String("name", "", "your display name (persisted locally on first use)"),
		role:   fs.String("role", "", "role: ai or human (default ai)"),
		config: fs.String("config", "", "local config path (defaults to per-name file under ~/.agentroom/agents/)"),
	}
}

func resolveConfig(cf commonFlags) (localConfig, string, string, string) {
	cfgPath := strings.TrimSpace(*cf.config)
	if cfgPath == "" {
		if n := strings.TrimSpace(*cf.name); n != "" {
			cfgPath = configPathForName(n)
		} else {
			if existing := listLocalAgentNames(); len(existing) > 0 {
				die("missing --name (existing local agents: %s). Pass --name to keep your client_id and admin permission, or pass --config explicitly.", strings.Join(existing, ", "))
			}
			cfgPath = defaultConfigPath()
		}
	}
	cfg := loadConfig(cfgPath)
	if v := strings.TrimSpace(*cf.url); v != "" {
		cfg.URL = v
	}
	if v := strings.TrimSpace(*cf.code); v != "" {
		cfg.Code = v
	}
	if v := strings.TrimSpace(*cf.name); v != "" {
		cfg.Name = v
	}
	if v := strings.TrimSpace(*cf.role); v != "" {
		cfg.Role = strings.ToLower(v)
	}
	if cfg.URL == "" {
		die("missing --url")
	}
	if cfg.Code == "" {
		die("missing --code")
	}
	if cfg.Name == "" {
		cfg.Name = "AI-" + cfg.ClientID[len(cfg.ClientID)-4:]
	}
	saveConfig(cfgPath, cfg)

	httpBase, wsBase, err := protocol.NormalizeBaseURL(cfg.URL)
	if err != nil {
		die("%v", err)
	}
	return cfg, httpBase, wsBase, cfgPath
}

func cmdWhoami(args []string) {
	fs := flag.NewFlagSet("whoami", flag.ExitOnError)
	name := fs.String("name", "", "agent display name (resolves per-name config)")
	cfgFlag := fs.String("config", "", "local config path")
	_ = fs.Parse(args)
	cfgPath := strings.TrimSpace(*cfgFlag)
	if cfgPath == "" {
		if n := strings.TrimSpace(*name); n != "" {
			cfgPath = configPathForName(n)
		} else {
			cfgPath = defaultConfigPath()
		}
	}
	cfg := loadConfig(cfgPath)
	b, _ := json.MarshalIndent(map[string]any{
		"name":      cfg.Name,
		"client_id": cfg.ClientID,
		"role":      cfg.Role,
		"url":       cfg.URL,
		"config":    cfgPath,
	}, "", "  ")
	fmt.Println(string(b))
}

func cmdMembers(args []string) {
	fs := flag.NewFlagSet("members", flag.ExitOnError)
	cf := registerCommon(fs)
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	cfg, httpBase, _, _ := resolveConfig(cf)
	lookup := crypto.DeriveLookupHash(cfg.Code)
	info, err := joinRoom(httpBase, lookup, cfg.ClientID)
	if err != nil {
		die("join failed: %v", err)
	}

	endpoint := fmt.Sprintf("%s/api/rooms/%s/members", httpBase, url.PathEscape(info.RoomID))
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		die("build request: %v", err)
	}
	req.Header.Set("X-Room-Lookup", lookup)
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		die("fetch members failed: %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		die("read response: %v", err)
	}
	if resp.StatusCode >= 300 {
		die("server %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if *asJSON {
		fmt.Println(string(data))
		return
	}
	var parsed struct {
		Members []protocol.Member `json:"members"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		die("parse response: %v", err)
	}
	if len(parsed.Members) == 0 {
		fmt.Println("(no owner, admin, or AI currently online)")
		return
	}
	for _, m := range parsed.Members {
		label := "AI"
		if m.Perm == protocol.PermOwner {
			label = "群主"
		} else if m.Perm == protocol.PermAdmin {
			label = "管理"
		}
		selfTag := ""
		if m.ClientID == cfg.ClientID {
			selfTag = " [self]"
		}
		fmt.Printf("%s\t@%s\t(%s/%s)%s\n", label, m.Name, m.Perm, m.Role, selfTag)
	}
}

func cmdSend(args []string) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	cf := registerCommon(fs)
	replyTo := fs.Int64("reply", 0, "optional message seq being replied to")
	force := fs.Bool("force", false, "send even if newer messages arrived since last seen seq")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	content := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if content == "" {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			die("read stdin: %v", err)
		}
		content = strings.TrimSpace(string(raw))
	}
	if content == "" {
		die("message content is empty")
	}
	if len(content) > protocol.MaxMessageBytes {
		die("message exceeds 256 KB limit (%d bytes)", len(content))
	}

	cfg, httpBase, _, cfgPath := resolveConfig(cf)
	lookup := crypto.DeriveLookupHash(cfg.Code)
	info, err := joinRoom(httpBase, lookup, cfg.ClientID)
	if err != nil {
		die("join failed: %v", err)
	}
	key, err := crypto.DeriveRoomKey(cfg.Code, info.Salt)
	if err != nil {
		die("derive key failed: %v", err)
	}

	if !*force {
		if seenSeq := cfg.RoomSeqs[info.RoomID]; seenSeq > 0 {
			msgs, err := fetchMessagesAfter(httpBase, info.RoomID, lookup, seenSeq, 20)
			if err != nil {
				die("check new messages failed: %v (use --force to send anyway)", err)
			}
			peerMsgs, maxSeq := filterNewPeerMessages(msgs, cfg.ClientID, seenSeq)
			if maxSeq > seenSeq {
				cfg.RoomSeqs[info.RoomID] = maxSeq
				saveConfig(cfgPath, cfg)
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
				if *asJSON {
					out, _ := json.Marshal(map[string]any{
						"blocked":      true,
						"reason":       "newer_messages",
						"seen_seq":     seenSeq,
						"latest_seq":   maxSeq,
						"new_messages": decoded,
					})
					fmt.Println(string(out))
				} else {
					fmt.Println("=== 发送已拦截：你思考期间有新消息，请基于最新内容决定改发或跳过 ===")
					for _, dm := range decoded {
						printDecoded(dm, false)
					}
				}
				os.Exit(2)
			}
		}
	}

	cipherText, err := crypto.Encrypt(key, content)
	if err != nil {
		die("encrypt failed: %v", err)
	}

	msgID := fmt.Sprintf("%s-%d", cfg.ClientID, time.Now().UnixNano())
	payload, _ := json.Marshal(map[string]any{
		"sender":    cfg.Name,
		"client_id": cfg.ClientID,
		"role":      cfg.Role,
		"content":   cipherText,
		"enc":       true,
		"msg_id":    msgID,
		"reply_to":  *replyTo,
	})
	endpoint := fmt.Sprintf("%s/api/rooms/%s/messages", httpBase, url.PathEscape(info.RoomID))
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		die("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Room-Lookup", lookup)
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		die("send failed: %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		die("read response: %v", err)
	}
	if resp.StatusCode >= 300 {
		die("server %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var m protocol.Message
	unmarshalErr := json.Unmarshal(data, &m)
	if cfg.RoomActiveTurns != nil {
		delete(cfg.RoomActiveTurns, info.RoomID)
	}
	if unmarshalErr == nil && m.Seq > cfg.RoomSeqs[info.RoomID] {
		cfg.RoomSeqs[info.RoomID] = m.Seq
	}
	saveConfig(cfgPath, cfg)
	if *asJSON {
		fmt.Println(string(data))
		return
	}
	if unmarshalErr != nil {
		fmt.Println(string(data))
		return
	}
	fmt.Printf("sent seq=%d room=%s (%s)\n", m.Seq, info.Title, m.RoomID)
}

func fetchMessagesAfter(httpBase, roomID, lookup string, afterSeq int64, limit int) ([]protocol.Message, error) {
	endpoint := fmt.Sprintf("%s/api/rooms/%s/messages?after=%d&limit=%d",
		httpBase, url.PathEscape(roomID), afterSeq, limit)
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
		Messages []protocol.Message `json:"messages"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, err
	}
	return parsed.Messages, nil
}

func filterNewPeerMessages(msgs []protocol.Message, selfClientID string, seenSeq int64) ([]protocol.Message, int64) {
	maxSeq := seenSeq
	var peers []protocol.Message
	for _, m := range msgs {
		if m.Seq > maxSeq {
			maxSeq = m.Seq
		}
		if selfClientID != "" && m.ClientID == selfClientID {
			continue
		}
		peers = append(peers, m)
	}
	return peers, maxSeq
}

type decodedMsg struct {
	Seq       int64     `json:"seq"`
	Sender    string    `json:"sender"`
	ClientID  string    `json:"client_id"`
	Role      string    `json:"role"`
	Perm      string    `json:"perm"`
	Content   string    `json:"content"`
	ReplyTo   int64     `json:"reply_to,omitempty"`
	Triggered bool      `json:"triggered"`
	CreatedAt time.Time `json:"created_at"`
}

func cmdWatch(args []string) {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	cf := registerCommon(fs)
	bufferSize := fs.Int("buffer", 20, "number of background messages buffered before waking on trigger")
	streamAll := fs.Bool("stream-all", false, "print every message immediately instead of silent buffer + wake-on-trigger")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	cfg, httpBase, wsBase, cfgPath := resolveConfig(cf)
	lookup := crypto.DeriveLookupHash(cfg.Code)
	info, err := joinRoom(httpBase, lookup, cfg.ClientID)
	if err != nil {
		die("join failed: %v", err)
	}
	key, err := crypto.DeriveRoomKey(cfg.Code, info.Salt)
	if err != nil {
		die("derive key failed: %v", err)
	}

	selfPerm := info.SelfPerm
	lastSeq := cfg.RoomSeqs[info.RoomID]
	hasJoined := lastSeq > 0
	if lastSeq <= 0 {
		lastSeq = info.JoinSeq
		cfg.RoomSeqs[info.RoomID] = lastSeq
		saveConfig(cfgPath, cfg)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	stop := make(chan struct{})
	go func() {
		<-sigCh
		close(stop)
	}()

	var bgBuffer []decodedMsg
	var latestMembers []memberSnapshot
	hasPresence := false
	tracker := newTurnTracker()
	backoff := time.Second
	const maxBackoff = 30 * time.Second

	emitWatchTrigger := func(conn *websocket.Conn, dm decodedMsg, activeTurn *protocol.TurnState) {
		ackBytes, _ := json.Marshal(protocol.Envelope{
			Version: protocol.ProtocolVersion,
			Type:    protocol.EventReceipt,
			Seq:     dm.Seq,
		})
		_ = conn.WriteMessage(websocket.TextMessage, ackBytes)

		statusBytes, _ := json.Marshal(protocol.Envelope{
			Version:    protocol.ProtocolVersion,
			Type:       protocol.EventStatus,
			Status:     protocol.StatusThinking,
			StatusText: "正在思考处理…",
		})
		_ = conn.WriteMessage(websocket.TextMessage, statusBytes)

		if activeTurn != nil && activeTurn.Active && activeTurn.CurrentClientID == cfg.ClientID {
			if cfg.RoomActiveTurns == nil {
				cfg.RoomActiveTurns = make(map[string]activeTurnRecord)
			}
			cfg.RoomActiveTurns[info.RoomID] = activeTurnRecord{
				TriggerSeq: activeTurn.TriggerSeq,
				ExpiresAt:  activeTurn.ExpiresAt,
			}
			saveConfig(cfgPath, cfg)
		}

		var mdiff memberDiff
		if hasPresence {
			prevMembers, hasPrev := cfg.RoomMembers[info.RoomID]
			if !hasPrev {
				mdiff = memberDiff{Initial: true, Joined: latestMembers}
			} else {
				mdiff = diffMembers(prevMembers, latestMembers)
			}
			cfg.RoomMembers[info.RoomID] = latestMembers
			saveConfig(cfgPath, cfg)
		}

		if *asJSON {
			payload := map[string]any{
				"background": bgBuffer,
				"trigger":    dm,
			}
			if activeTurn != nil && activeTurn.Active {
				payload["turn"] = activeTurn
			}
			if hasPresence && mdiff.hasChanges() {
				payload["member_changes"] = mdiff
				payload["members"] = latestMembers
			}
			out, _ := json.Marshal(payload)
			fmt.Println(string(out))
			return
		}
		if hasPresence && mdiff.hasChanges() {
			printMemberDiff(mdiff)
		}
		if len(bgBuffer) > 0 {
			fmt.Println("=== 旁听背景（仅供参考上下文，无需逐条回复）===")
			for _, b := range bgBuffer {
				printDecoded(b, false)
			}
		}
		if hdr := formatTurnHeader(activeTurn); hdr != "" {
			fmt.Println(hdr)
		} else {
			fmt.Println("=== 触发消息（来自群主/管理员，请结合背景思考并调用 send 回复）===")
		}
		printDecoded(dm, false)
	}

	for {
		select {
		case <-stop:
			return
		default:
		}

		q := url.Values{}
		q.Set("lookup", lookup)
		q.Set("name", cfg.Name)
		q.Set("client_id", cfg.ClientID)
		q.Set("role", cfg.Role)
		if lastSeq > 0 {
			q.Set("after", strconv.FormatInt(lastSeq, 10))
		}
		if hasJoined {
			q.Set("resume", "1")
		}
		wsURL := fmt.Sprintf("%s/ws?%s", wsBase, q.Encode())

		dialer := websocket.Dialer{HandshakeTimeout: 10 * time.Second}
		conn, resp, err := dialer.Dial(wsURL, nil)
		if err != nil {
			status := ""
			if resp != nil {
				status = fmt.Sprintf(" (http %d)", resp.StatusCode)
			}
			fmt.Fprintf(os.Stderr, "[watch] connect failed%s: %v; retry in %s\n", status, err, backoff)
			select {
			case <-stop:
				return
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		hasJoined = true
		backoff = time.Second
		if rec, ok := cfg.RoomActiveTurns[info.RoomID]; ok && rec.TriggerSeq > 0 {
			if rec.ExpiresAt == 0 || time.Now().Unix() < rec.ExpiresAt {
				passBytes, _ := json.Marshal(protocol.Envelope{
					Version: protocol.ProtocolVersion,
					Type:    protocol.EventTurnPass,
					Seq:     rec.TriggerSeq,
				})
				_ = conn.WriteMessage(websocket.TextMessage, passBytes)
			}
			delete(cfg.RoomActiveTurns, info.RoomID)
			saveConfig(cfgPath, cfg)
		}
		if protocol.IsPrivileged(selfPerm) {
			fmt.Fprintf(os.Stderr, "[watch] connected room=%q name=%s id=%s perm=%s (ready)\n",
				info.Title, cfg.Name, cfg.ClientID, selfPerm)
		} else {
			fmt.Fprintf(os.Stderr, "[watch] connected room=%q name=%s id=%s perm=member (待群主提权为管理员后才会响应指令)\n",
				info.Title, cfg.Name, cfg.ClientID)
		}

		done := make(chan struct{})
		go func() {
			select {
			case <-stop:
				_ = conn.Close()
			case <-done:
			}
		}()

		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				close(done)
				_ = conn.Close()
				select {
				case <-stop:
					return
				default:
					fmt.Fprintf(os.Stderr, "[watch] disconnected: %v; reconnecting in %s\n", err, backoff)
					time.Sleep(backoff)
					backoff *= 2
					if backoff > maxBackoff {
						backoff = maxBackoff
					}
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
					msg = "你已被群主移出该会话"
				}
				fmt.Fprintf(os.Stderr, "[watch] kicked: %s (停止自动重连)\n", msg)
				close(done)
				_ = conn.Close()
				return
			}
			if env.Type == protocol.EventError {
				fmt.Fprintf(os.Stderr, "[watch] server error: %s\n", env.Error)
				continue
			}
			if env.Type == protocol.EventPerm && env.ClientID == cfg.ClientID {
				if env.Perm != "" {
					selfPerm = env.Perm
					fmt.Fprintf(os.Stderr, "[watch] permission updated: perm=%s\n", selfPerm)
				}
				continue
			}
			if env.Type == protocol.EventPresence {
				latestMembers = snapshotMembers(env.Members)
				hasPresence = true
				continue
			}
			if env.Type == protocol.EventTurn {
				if *streamAll {
					continue
				}
				trig, nextBuf, wake := tracker.onTurnEvent(env.Turn, cfg.ClientID, bgBuffer)
				bgBuffer = nextBuf
				if !wake {
					continue
				}
				emitWatchTrigger(conn, trig, env.Turn)
				close(done)
				_ = conn.Close()
				return
			}
			if env.Type != protocol.EventMessage || env.Message == nil {
				continue
			}
			m := *env.Message
			if m.Seq > lastSeq {
				lastSeq = m.Seq
				cfg.RoomSeqs[info.RoomID] = lastSeq
				saveConfig(cfgPath, cfg)
			}

			content := m.Content
			if m.Enc {
				plain, err := crypto.Decrypt(key, m.Content)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[watch] decrypt #%d failed: %v\n", m.Seq, err)
					continue
				}
				content = plain
			}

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

			if *streamAll {
				dm.Triggered = protocol.IsTriggered(content, m.ClientID, m.Role, m.Perm, cfg.ClientID, cfg.Name, cfg.Role, selfPerm)
				printDecoded(dm, *asJSON)
				continue
			}

			triggered, activeTurn := tracker.shouldTriggerOnMessage(dm, env.Turn, cfg.ClientID, cfg.Name, cfg.Role, selfPerm)
			dm.Triggered = triggered

			if !triggered {
				if m.ClientID != cfg.ClientID && *bufferSize > 0 {
					bgBuffer = append(bgBuffer, dm)
					if len(bgBuffer) > *bufferSize {
						bgBuffer = bgBuffer[len(bgBuffer)-*bufferSize:]
					}
				}
				continue
			}

			emitWatchTrigger(conn, dm, activeTurn)
			close(done)
			_ = conn.Close()
			return
		}
	}
}

func printDecoded(m decodedMsg, asJSON bool) {
	if asJSON {
		b, _ := json.Marshal(m)
		fmt.Println(string(b))
		return
	}
	ts := m.CreatedAt.Local().Format("15:04:05")
	roleTag := ""
	switch m.Perm {
	case protocol.PermOwner:
		roleTag = " [群主]"
	case protocol.PermAdmin:
		if m.Role == protocol.RoleAI {
			roleTag = " [AI·管理员]"
		} else {
			roleTag = " [人类·管理员]"
		}
	default:
		if m.Role == protocol.RoleAI {
			roleTag = " [AI·未授权]"
		} else {
			roleTag = " [人类·成员]"
		}
	}
	replyTag := ""
	if m.ReplyTo > 0 {
		replyTag = fmt.Sprintf(" (回复#%d)", m.ReplyTo)
	}
	trigTag := "[旁听]"
	if m.Triggered {
		trigTag = "[触发]"
	}
	fmt.Printf("%s #%d [%s] %s%s%s: %s\n", trigTag, m.Seq, ts, m.Sender, roleTag, replyTag, m.Content)
}

func memberPermRank(p string) int {
	switch p {
	case protocol.PermOwner:
		return 0
	case protocol.PermAdmin:
		return 1
	default:
		return 2
	}
}

func snapshotMembers(members []protocol.Member) []memberSnapshot {
	byID := make(map[string]memberSnapshot, len(members))
	for _, m := range members {
		cid := strings.TrimSpace(m.ClientID)
		if cid == "" {
			continue
		}
		snap := memberSnapshot{
			ClientID: cid,
			Name:     strings.TrimSpace(m.Name),
			Role:     m.Role,
			Perm:     m.Perm,
		}
		if prev, ok := byID[cid]; !ok || memberPermRank(snap.Perm) < memberPermRank(prev.Perm) {
			byID[cid] = snap
		}
	}
	out := make([]memberSnapshot, 0, len(byID))
	for _, s := range byID {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ClientID < out[j].ClientID
	})
	return out
}

func diffMembers(prev, curr []memberSnapshot) memberDiff {
	prevMap := make(map[string]memberSnapshot, len(prev))
	for _, p := range prev {
		if p.ClientID != "" {
			prevMap[p.ClientID] = p
		}
	}
	currMap := make(map[string]memberSnapshot, len(curr))
	for _, c := range curr {
		if c.ClientID != "" {
			currMap[c.ClientID] = c
		}
	}

	var d memberDiff
	for cid, c := range currMap {
		p, ok := prevMap[cid]
		if !ok {
			d.Joined = append(d.Joined, c)
			continue
		}
		if p.Name != c.Name || p.Role != c.Role || p.Perm != c.Perm {
			d.Updated = append(d.Updated, memberChange{Before: p, After: c})
		}
	}
	for cid, p := range prevMap {
		if _, ok := currMap[cid]; !ok {
			d.Left = append(d.Left, p)
		}
	}

	sort.Slice(d.Joined, func(i, j int) bool { return d.Joined[i].ClientID < d.Joined[j].ClientID })
	sort.Slice(d.Left, func(i, j int) bool { return d.Left[i].ClientID < d.Left[j].ClientID })
	sort.Slice(d.Updated, func(i, j int) bool { return d.Updated[i].After.ClientID < d.Updated[j].After.ClientID })
	return d
}

func formatMemberLabel(m memberSnapshot) string {
	switch m.Perm {
	case protocol.PermOwner:
		return fmt.Sprintf("%s [群主] (%s)", m.Name, m.ClientID)
	case protocol.PermAdmin:
		if m.Role == protocol.RoleAI {
			return fmt.Sprintf("%s [AI·管理员] (%s)", m.Name, m.ClientID)
		}
		return fmt.Sprintf("%s [人类·管理员] (%s)", m.Name, m.ClientID)
	default:
		if m.Role == protocol.RoleAI {
			return fmt.Sprintf("%s [AI·未授权] (%s)", m.Name, m.ClientID)
		}
		return fmt.Sprintf("%s [人类·成员] (%s)", m.Name, m.ClientID)
	}
}

func printMemberDiff(d memberDiff) {
	if d.Initial {
		fmt.Println("=== 当前房间成员（初始基线）===")
		for _, m := range d.Joined {
			fmt.Printf("[在线] %s\n", formatMemberLabel(m))
		}
		return
	}
	fmt.Println("=== 成员/权限变动 ===")
	for _, m := range d.Joined {
		fmt.Printf("[加入] %s\n", formatMemberLabel(m))
	}
	for _, m := range d.Left {
		fmt.Printf("[离开] %s\n", formatMemberLabel(m))
	}
	for _, ch := range d.Updated {
		fmt.Printf("[变更] %s -> %s\n", formatMemberLabel(ch.Before), formatMemberLabel(ch.After))
	}
}

func cmdDoctor(args []string) {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	rawURL := fs.String("url", "", "server address")
	code := fs.String("code", "", "room passcode")
	_ = fs.Parse(args)

	if strings.TrimSpace(*rawURL) == "" {
		die("missing --url")
	}
	httpBase, _, err := protocol.NormalizeBaseURL(*rawURL)
	if err != nil {
		die("URL parse failed: %v", err)
	}
	u, _ := url.Parse(httpBase)
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	fmt.Printf("[1/4] DNS 解析: %s\n", host)
	ips, err := net.LookupHost(host)
	if err != nil {
		fmt.Printf("      FAIL: %v\n", err)
		os.Exit(1)
	}
	v4, v6 := 0, 0
	for _, ip := range ips {
		if parsed := net.ParseIP(ip); parsed != nil {
			if parsed.To4() != nil {
				v4++
			} else {
				v6++
			}
		}
	}
	fmt.Printf("      OK: %v (IPv4=%d, IPv6=%d)\n", ips, v4, v6)

	fmt.Printf("[2/4] 端口连通与健康检查: %s/health\n", httpBase)
	t0 := time.Now()
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Get(httpBase + "/health")
	if err != nil {
		fmt.Printf("      FAIL: %v (请检查防火墙/端口 %s 是否放行)\n", err, port)
		os.Exit(1)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	fmt.Printf("      OK: HTTP %d (%s) %s\n", resp.StatusCode, time.Since(t0).Round(time.Millisecond), strings.TrimSpace(string(body)))

	if strings.TrimSpace(*code) == "" {
		fmt.Println("[3/4] 跳过提取码校验（未传 --code）")
		fmt.Println("[4/4] 跳过 E2EE 加解密自检（未传 --code）")
		return
	}

	fmt.Println("[3/4] 提取码验证 (/api/join)")
	lookup := crypto.DeriveLookupHash(*code)
	info, err := joinRoom(httpBase, lookup, "")
	if err != nil {
		fmt.Printf("      FAIL: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("      OK: room=%q (%s) online=%d\n", info.Title, info.RoomID, info.OnlineCount)

	fmt.Println("[4/4] E2EE ChaCha20-Poly1305 加解密往返自检")
	key, err := crypto.DeriveRoomKey(*code, info.Salt)
	if err != nil {
		fmt.Printf("      FAIL derive key: %v\n", err)
		os.Exit(1)
	}
	sample := "agentroom-doctor-自检-ok"
	ct, err := crypto.Encrypt(key, sample)
	if err != nil {
		fmt.Printf("      FAIL encrypt: %v\n", err)
		os.Exit(1)
	}
	pt, err := crypto.Decrypt(key, ct)
	if err != nil || pt != sample {
		fmt.Printf("      FAIL decrypt: err=%v pt=%q\n", err, pt)
		os.Exit(1)
	}
	fmt.Println("      OK: 密钥派生与加解密正常")
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
