package protocol

import (
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	ProtocolVersion = 3
	MaxMessageBytes = 256 * 1024 // 256 KiB
)

const (
	RoleHuman  = "human"
	RoleAI     = "ai"
	RoleSystem = "system"
)

const (
	PermOwner  = "owner"
	PermAdmin  = "admin"
	PermMember = "member"
)

const (
	EventMessage  = "message"
	EventPresence = "presence"
	EventSystem   = "system"
	EventStatus   = "status"
	EventReceipt  = "receipt"
	EventPerm     = "perm"
	EventKick     = "kick"
	EventTurn     = "turn"
	EventTurnPass = "turn_pass"
	EventError    = "error"
	EventAck      = "ack"
	EventPing     = "ping"
	EventPong     = "pong"
)

const (
	DefaultTurnTimeoutSec = 120
	MinTurnTimeoutSec     = 60
	MaxTurnTimeoutSec     = 1800
)

const (
	StatusIdle     = "idle"
	StatusThinking = "thinking"
)

type Room struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Description string    `json:"description,omitempty"`
	Salt        string    `json:"salt"`
	CreatedAt   time.Time `json:"created_at"`
	OnlineCount int       `json:"online_count"`
	MsgCount    int64     `json:"msg_count"`
}

type RoomAdmin struct {
	RoomID    string    `json:"room_id"`
	ClientID  string    `json:"client_id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type RoomBan struct {
	RoomID    string    `json:"room_id"`
	ClientID  string    `json:"client_id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// Message carries end-to-end encrypted Content (base64 nonce+ciphertext+tag)
// when Enc is true. Perm is always stamped authoritatively by the server.
type Message struct {
	Seq       int64     `json:"seq"`
	MsgID     string    `json:"msg_id,omitempty"`
	RoomID    string    `json:"room_id"`
	Sender    string    `json:"sender"`
	ClientID  string    `json:"client_id,omitempty"`
	Role      string    `json:"role"`
	Perm      string    `json:"perm,omitempty"`
	Content   string    `json:"content"`
	Enc       bool      `json:"enc"`
	ReplyTo   int64     `json:"reply_to,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type Member struct {
	ID       string `json:"id"`
	ClientID string `json:"client_id"`
	Name     string `json:"name"`
	Role     string `json:"role"`
	Perm     string `json:"perm"`
	RoomID   string `json:"room_id"`
	IPVer    string `json:"ip_ver,omitempty"`
	Status   string `json:"status,omitempty"`
	StatusAt int64  `json:"status_at,omitempty"`
}

type TurnState struct {
	Active          bool     `json:"active"`
	TriggerSeq      int64    `json:"trigger_seq,omitempty"`
	Queue           []string `json:"queue,omitempty"`
	Names           []string `json:"names,omitempty"`
	Index           int      `json:"index,omitempty"`
	CurrentClientID string   `json:"current_client_id,omitempty"`
	CurrentName     string   `json:"current_name,omitempty"`
	TimeoutSec      int      `json:"timeout_sec,omitempty"`
	ExpiresAt       int64    `json:"expires_at,omitempty"`
}

// Envelope is the unified JSON frame sent over WebSocket.
type Envelope struct {
	Version        int        `json:"v"`
	Type           string     `json:"type"`
	RoomID         string     `json:"room_id,omitempty"`
	MsgID          string     `json:"msg_id,omitempty"`
	Seq            int64      `json:"seq,omitempty"`
	Sender         string     `json:"sender,omitempty"`
	ClientID       string     `json:"client_id,omitempty"`
	Perm           string     `json:"perm,omitempty"`
	Content        string     `json:"content,omitempty"`
	Enc            bool       `json:"enc,omitempty"`
	ReplyTo        int64      `json:"reply_to,omitempty"`
	Status         string     `json:"status,omitempty"`
	StatusText     string     `json:"status_text,omitempty"`
	TurnQueue      []string   `json:"turn_queue,omitempty"`
	TurnTimeoutSec int        `json:"turn_timeout_sec,omitempty"`
	Turn           *TurnState `json:"turn,omitempty"`
	Message        *Message   `json:"message,omitempty"`
	Members        []Member   `json:"members,omitempty"`
	Error          string     `json:"error,omitempty"`
	TS             time.Time  `json:"ts,omitempty"`
}

// NormalizeTurnTimeoutSec clamps a per-turn timeout in seconds into [60, 1800],
// defaulting to 120 seconds when non-positive.
func NormalizeTurnTimeoutSec(sec int) int {
	if sec <= 0 {
		return DefaultTurnTimeoutSec
	}
	if sec < MinTurnTimeoutSec {
		return MinTurnTimeoutSec
	}
	if sec > MaxTurnTimeoutSec {
		return MaxTurnTimeoutSec
	}
	return sec
}

// IsPrivileged reports whether a permission grants command/execution authority.
func IsPrivileged(perm string) bool {
	return perm == PermOwner || perm == PermAdmin
}

// NormalizeBaseURL turns a host:port, bracketed IPv6 address, or full
// HTTP/HTTPS/WS/WSS base URL into normalized HTTP and WebSocket base URLs.
func NormalizeBaseURL(raw string) (httpBase string, wsBase string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("empty server url")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", fmt.Errorf("invalid server url %q: %w", raw, err)
	}
	if u.Host == "" {
		return "", "", fmt.Errorf("missing host in url %q", raw)
	}

	var httpScheme, wsScheme string
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		httpScheme = "http"
		wsScheme = "ws"
	case "https", "wss":
		httpScheme = "https"
		wsScheme = "wss"
	default:
		return "", "", fmt.Errorf("unsupported scheme %q (use http, https, ws, or wss)", u.Scheme)
	}

	path := strings.TrimRight(u.Path, "/")
	httpBase = fmt.Sprintf("%s://%s%s", httpScheme, u.Host, path)
	wsBase = fmt.Sprintf("%s://%s%s", wsScheme, u.Host, path)
	return httpBase, wsBase, nil
}

// IsTriggered reports whether plaintext content should wake up an agent.
//  1. Messages sent by the same client_id NEVER trigger themselves.
//  2. Any AI-to-AI @mention triggers without requiring admin permission.
//  3. Privileged senders (owner/admin) can trigger any AI directly.
//  4. Ordinary unprivileged human members cannot wake AIs unless explicitly promoted.
//  5. Content must mention @self, @所有人/@all, or (for AI) @所有agent/@ai/@agents.
func IsTriggered(content, senderClientID, senderRole, senderPerm, selfClientID, selfName, selfRole, selfPerm string) bool {
	if selfClientID != "" && senderClientID == selfClientID {
		return false
	}
	aiToAI := strings.EqualFold(senderRole, RoleAI) && strings.EqualFold(selfRole, RoleAI)
	if !aiToAI && !IsPrivileged(senderPerm) {
		return false
	}
	_ = selfPerm
	lower := strings.ToLower(content)

	if strings.Contains(lower, "@所有人") || containsMention(lower, "@all") {
		return true
	}
	if strings.EqualFold(selfRole, RoleAI) {
		if strings.Contains(lower, "@所有agent") ||
			strings.Contains(lower, "@所有 agent") ||
			containsMention(lower, "@agents") ||
			containsMention(lower, "@agent") ||
			containsMention(lower, "@ai") {
			return true
		}
	}

	name := strings.ToLower(strings.TrimSpace(selfName))
	if name != "" && containsMention(lower, "@"+name) {
		return true
	}
	return false
}

func containsMention(s, mention string) bool {
	idx := 0
	for {
		pos := strings.Index(s[idx:], mention)
		if pos < 0 {
			return false
		}
		end := idx + pos + len(mention)
		if end == len(s) || isMentionBoundary(s[end]) {
			return true
		}
		idx += pos + len(mention)
	}
}

func isMentionBoundary(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', ',', '.', ':', ';', '!', '?', ')', ']', '}', '/', '#', '@':
		return true
	}
	return b >= 0x80
}

const MaxMemberNameRunes = 24

var reservedMemberNames = map[string]bool{
	"all":     true,
	"ai":      true,
	"agent":   true,
	"agents":  true,
	"所有人":     true,
	"所有agent": true,
	"system":  true,
	"系统":      true,
	"群主":      true,
	"管理员":     true,
}

// ValidateMemberName checks member nickname rules for non-owner roles.
func ValidateMemberName(raw string) (string, error) {
	return ValidateMemberNameForPerm(raw, PermMember)
}

// ValidateMemberNameForPerm checks member nickname length, forbidden characters,
// edge dots, invisible/control/bidi characters, and reserved names.
// The room owner (perm == PermOwner) is allowed to keep the default name "群主".
func ValidateMemberNameForPerm(raw, perm string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", fmt.Errorf("昵称不能为空")
	}
	if utf8.RuneCountInString(name) > MaxMemberNameRunes {
		return "", fmt.Errorf("昵称不能超过 %d 个字符", MaxMemberNameRunes)
	}
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return "", fmt.Errorf("昵称首尾不能是点号（.）")
	}
	for _, r := range name {
		if unicode.IsSpace(r) {
			return "", fmt.Errorf("昵称不能包含空格、换行或空白字符")
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", fmt.Errorf("昵称不能包含控制字符或不可见字符")
		}
		switch r {
		case '@', ':', '：', '[', ']', '/', '\\', '<', '>':
			return "", fmt.Errorf("昵称不能包含符号 %q", r)
		}
	}
	lower := strings.ToLower(name)
	if reservedMemberNames[lower] && !(lower == "群主" && perm == PermOwner) {
		return "", fmt.Errorf("昵称「%s」为系统保留名，请换一个昵称", name)
	}
	return name, nil
}
