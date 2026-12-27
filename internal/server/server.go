package server

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"agentroom/internal/crypto"
	"agentroom/internal/protocol"
	"agentroom/internal/store"

	"github.com/gorilla/websocket"
)

//go:embed web/*
var webFS embed.FS

type Config struct {
	Addr      string
	AdminAddr string
	Domain    string
	IPv6Only  bool
	TLSCert   string
	TLSKey    string
}

type Server struct {
	cfg      Config
	store    *store.Store
	hub      *Hub
	limiter  *RateLimiter
	upgrader websocket.Upgrader
	pubMux   *http.ServeMux
	admMux   *http.ServeMux
}

func New(cfg Config, st *store.Store) *Server {
	s := &Server{
		cfg:     cfg,
		store:   st,
		hub:     NewHub(),
		limiter: NewRateLimiter(),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  8192,
			WriteBufferSize: 8192,
			CheckOrigin:     func(r *http.Request) bool { return true },
		},
		pubMux: http.NewServeMux(),
		admMux: http.NewServeMux(),
	}
	if cfg.Domain != "" && st.GetSetting("domain", "") == "" {
		_ = st.SetSetting("domain", cfg.Domain)
	}
	s.publicRoutes()
	s.adminRoutes()
	return s
}

func (s *Server) PublicHandler() http.Handler {
	return s.cors(s.pubMux)
}

func (s *Server) AdminHandler() http.Handler {
	return s.admMux
}

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Room-Lookup, X-Owner-Secret")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isOwnerSecret(candidate string) bool {
	secret := s.store.OwnerSecret()
	if secret == "" || candidate == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(secret)) == 1
}

// resolvePerm returns the authoritative permission for a client in a room.
// Clients can NEVER self-claim owner or admin.
func (s *Server) resolvePerm(roomID, clientID, ownerSecret string) string {
	if s.isOwnerSecret(ownerSecret) {
		return protocol.PermOwner
	}
	if s.store.IsRoomAdmin(roomID, clientID) {
		return protocol.PermAdmin
	}
	return protocol.PermMember
}

func (s *Server) publicRoutes() {
	s.pubMux.HandleFunc("GET /health", s.handleHealth)
	s.pubMux.HandleFunc("POST /api/join", s.handleJoin)
	s.pubMux.HandleFunc("POST /api/rooms/{id}/owner-login", s.handleOwnerLogin)
	s.pubMux.HandleFunc("POST /api/rooms/{id}/messages", s.handlePostMessage)
	s.pubMux.HandleFunc("GET /api/rooms/{id}/messages", s.handleSyncMessages)
	s.pubMux.HandleFunc("GET /api/rooms/{id}/members", s.handleListMembers)
	s.pubMux.HandleFunc("POST /api/rooms/{id}/rename", s.handleRenameMember)
	s.pubMux.HandleFunc("GET /ws", s.handleWS)
	s.pubMux.HandleFunc("GET /crypto.js", s.serveWebFile("web/crypto.js", "application/javascript; charset=utf-8"))
	s.pubMux.HandleFunc("GET /", s.serveWebFile("web/client.html", "text/html; charset=utf-8"))
}

func (s *Server) adminRoutes() {
	s.admMux.HandleFunc("GET /api/admin/config", s.handleAdminGetConfig)
	s.admMux.HandleFunc("POST /api/admin/config", s.handleAdminSetConfig)
	s.admMux.HandleFunc("GET /api/admin/rooms", s.handleAdminListRooms)
	s.admMux.HandleFunc("POST /api/admin/rooms", s.handleAdminCreateRoom)
	s.admMux.HandleFunc("DELETE /api/admin/rooms/{id}", s.handleAdminDeleteRoom)
	s.admMux.HandleFunc("GET /api/admin/rooms/{id}/export", s.handleAdminExportRoom)
	s.admMux.HandleFunc("GET /api/admin/rooms/{id}/members", s.handleAdminListMembers)
	s.admMux.HandleFunc("POST /api/admin/rooms/{id}/kick", s.handleAdminKickMember)
	s.admMux.HandleFunc("GET /api/admin/rooms/{id}/admins", s.handleAdminListAdmins)
	s.admMux.HandleFunc("POST /api/admin/rooms/{id}/admins", s.handleAdminSetAdmin)
	s.admMux.HandleFunc("GET /api/admin/rooms/{id}/bans", s.handleAdminListBans)
	s.admMux.HandleFunc("DELETE /api/admin/rooms/{id}/bans", s.handleAdminUnban)
	s.admMux.HandleFunc("GET /api/admin/ratelimit", s.handleAdminListBlocked)
	s.admMux.HandleFunc("DELETE /api/admin/ratelimit", s.handleAdminUnblock)
	s.admMux.HandleFunc("GET /crypto.js", s.serveWebFile("web/crypto.js", "application/javascript; charset=utf-8"))
	s.admMux.HandleFunc("GET /", s.serveWebFile("web/admin.html", "text/html; charset=utf-8"))
}

func (s *Server) serveWebFile(path, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if path == "web/client.html" && r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if path == "web/admin.html" && r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(webFS, path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"protocol_version": protocol.ProtocolVersion,
		"max_msg_bytes":    protocol.MaxMessageBytes,
		"ip_ver":           detectIPVersion(r.RemoteAddr),
		"tls":              s.cfg.TLSCert != "" && s.cfg.TLSKey != "",
		"time":             time.Now().UTC(),
	})
}

func (s *Server) verifyLookup(w http.ResponseWriter, r *http.Request, lookupHash string) (*protocol.Room, bool) {
	key := ClientRateKey(r.RemoteAddr)
	if s.limiter.IsBlocked(key) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "错误次数过多，该 IP 已被限制 24 小时，请联系服务端管理员解封",
		})
		return nil, false
	}
	room, err := s.store.GetRoomByLookupHash(lookupHash)
	if err != nil {
		if errors.Is(err, store.ErrRoomNotFound) {
			count := s.limiter.RecordFailure(key)
			remaining := MaxFailedAttempts - count
			if remaining < 0 {
				remaining = 0
			}
			writeJSON(w, http.StatusNotFound, map[string]any{
				"error":     fmt.Sprintf("会话不存在或提取码无效（24 小时内还可尝试 %d 次）", remaining),
				"remaining": remaining,
			})
			return nil, false
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return nil, false
	}
	return room, true
}

func (s *Server) handleOwnerLogin(w http.ResponseWriter, r *http.Request) {
	roomID := r.PathValue("id")
	var req struct {
		LookupHash string `json:"lookup_hash"`
		ClientID   string `json:"client_id"`
		Password   string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式无效"})
		return
	}
	lookupHash := strings.TrimSpace(req.LookupHash)
	if lookupHash == "" {
		lookupHash = strings.TrimSpace(r.Header.Get("X-Room-Lookup"))
	}
	room, ok := s.verifyLookup(w, r, lookupHash)
	if !ok {
		return
	}
	if room.ID != roomID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "提取码与房间不匹配"})
		return
	}
	if !s.store.HasOwnerPassword() {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "服务端尚未在本机管理台设置群主远程登录口令"})
		return
	}
	key := ClientRateKey(r.RemoteAddr)
	if s.limiter.IsBlocked(key) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "错误次数过多，该 IP 已被限制 24 小时，请联系服务端管理员解封",
		})
		return
	}
	if !s.store.VerifyOwnerPassword(req.Password) {
		count := s.limiter.RecordFailure(key)
		remaining := MaxFailedAttempts - count
		if remaining < 0 {
			remaining = 0
		}
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":     fmt.Sprintf("群主口令错误（24 小时内还可尝试 %d 次）", remaining),
			"remaining": remaining,
		})
		return
	}
	clientID := strings.TrimSpace(req.ClientID)
	if clientID != "" {
		s.hub.UpdateClientPerm(room.ID, clientID, protocol.PermOwner)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"perm":        protocol.PermOwner,
		"owner_token": s.store.OwnerSecret(),
	})
}

func (s *Server) handleJoin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LookupHash  string `json:"lookup_hash"`
		ClientID    string `json:"client_id"`
		OwnerSecret string `json:"owner_secret"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式无效"})
		return
	}
	room, ok := s.verifyLookup(w, r, req.LookupHash)
	if !ok {
		return
	}
	ownerSecret := strings.TrimSpace(req.OwnerSecret)
	if ownerSecret == "" {
		ownerSecret = strings.TrimSpace(r.Header.Get("X-Owner-Secret"))
	}
	clientID := strings.TrimSpace(req.ClientID)
	perm := s.resolvePerm(room.ID, clientID, ownerSecret)
	if perm != protocol.PermOwner && clientID != "" {
		if banned, err := s.store.IsRoomBanned(room.ID, clientID); err == nil && banned {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "你已被群主移出并封禁，如需重进请联系群主解封"})
			return
		}
	}
	joinSeq, err := s.store.MaxSeq(room.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	room.OnlineCount = s.hub.RoomCount(room.ID)
	scheme := "http"
	if s.cfg.TLSCert != "" && s.cfg.TLSKey != "" {
		scheme = "https"
	}
	effDomain, _ := s.effectiveDomain()
	writeJSON(w, http.StatusOK, map[string]any{
		"room_id":      room.ID,
		"title":        room.Title,
		"description":  room.Description,
		"salt":         room.Salt,
		"join_seq":     joinSeq,
		"online_count": room.OnlineCount,
		"max_bytes":    protocol.MaxMessageBytes,
		"self_perm":    perm,
		"domain":       effDomain,
		"public_port":  s.publicPort(),
		"scheme":       scheme,
	})
}

func (s *Server) handlePostMessage(w http.ResponseWriter, r *http.Request) {
	roomID := r.PathValue("id")
	lookupHash := strings.TrimSpace(r.Header.Get("X-Room-Lookup"))
	room, ok := s.verifyLookup(w, r, lookupHash)
	if !ok {
		return
	}
	if room.ID != roomID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "提取码与房间不匹配"})
		return
	}

	var req struct {
		Sender         string   `json:"sender"`
		ClientID       string   `json:"client_id"`
		Role           string   `json:"role"`
		Content        string   `json:"content"`
		Enc            bool     `json:"enc"`
		MsgID          string   `json:"msg_id"`
		ReplyTo        int64    `json:"reply_to"`
		TurnQueue      []string `json:"turn_queue"`
		TurnTimeoutSec int      `json:"turn_timeout_sec"`
	}
	maxBody := int64(protocol.MaxMessageBytes*2 + 4096)
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "消息体无效或超过 256 KB 限制"})
		return
	}
	if len(req.Content) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "消息内容为空"})
		return
	}
	if len(req.Content) > protocol.MaxMessageBytes*2 {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "消息超过 256 KB 限制"})
		return
	}
	sender := strings.TrimSpace(req.Sender)
	if sender == "" {
		sender = "guest"
	}
	clientID := strings.TrimSpace(req.ClientID)
	perm := s.resolvePerm(room.ID, clientID, strings.TrimSpace(r.Header.Get("X-Owner-Secret")))
	if perm != protocol.PermOwner && clientID != "" {
		if banned, err := s.store.IsRoomBanned(room.ID, clientID); err == nil && banned {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "你已被群主移出并封禁"})
			return
		}
	}
	saved, err := s.acceptAndBroadcastMessage(&protocol.Message{
		MsgID:    strings.TrimSpace(req.MsgID),
		RoomID:   room.ID,
		Sender:   sender,
		ClientID: clientID,
		Role:     normalizeRole(req.Role),
		Perm:     perm,
		Content:  req.Content,
		Enc:      req.Enc,
		ReplyTo:  req.ReplyTo,
	}, req.TurnQueue, req.TurnTimeoutSec, true)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) acceptAndBroadcastMessage(msg *protocol.Message, turnQueue []string, turnTimeoutSec int, forceAIIdleBroadcast bool) (*protocol.Message, error) {
	saved, err := s.store.SaveMessage(msg)
	if err != nil {
		return nil, err
	}
	turnTimeout := time.Duration(protocol.NormalizeTurnTimeoutSec(turnTimeoutSec)) * time.Second
	turnState := s.hub.OnMessageSaved(saved, turnQueue, turnTimeout)
	s.hub.BroadcastMessage(saved, turnState)
	if saved.ClientID != "" {
		s.hub.SetStatus(saved.RoomID, saved.ClientID, protocol.StatusIdle, "")
		if forceAIIdleBroadcast && saved.Role == protocol.RoleAI {
			s.hub.BroadcastEnvelope(saved.RoomID, protocol.Envelope{
				Type:     protocol.EventStatus,
				RoomID:   saved.RoomID,
				ClientID: saved.ClientID,
				Sender:   saved.Sender,
				Status:   protocol.StatusIdle,
			})
		}
	}
	return saved, nil
}

func (s *Server) handleSyncMessages(w http.ResponseWriter, r *http.Request) {
	roomID := r.PathValue("id")
	lookupHash := strings.TrimSpace(r.Header.Get("X-Room-Lookup"))
	room, ok := s.verifyLookup(w, r, lookupHash)
	if !ok {
		return
	}
	if room.ID != roomID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "提取码与房间不匹配"})
		return
	}
	beforeSeq, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	afterSeq, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))

	if beforeSeq > 0 {
		if afterSeq < 0 {
			afterSeq = 0
		}
		msgs, err := s.store.ListMessagesBefore(room.ID, beforeSeq, afterSeq, limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
		return
	}

	if afterSeq <= 0 {
		writeJSON(w, http.StatusOK, map[string]any{"messages": []protocol.Message{}})
		return
	}
	msgs, err := s.store.ListMessagesAfter(room.ID, afterSeq, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

// handleListMembers returns only the online owner, admins, and AI agents for a room.
// Ordinary human members are intentionally excluded so AI agents only see/mention authorized roles and peers.
func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	roomID := r.PathValue("id")
	lookupHash := strings.TrimSpace(r.Header.Get("X-Room-Lookup"))
	room, ok := s.verifyLookup(w, r, lookupHash)
	if !ok {
		return
	}
	if room.ID != roomID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "房间码与房间不匹配"})
		return
	}
	all := s.hub.RoomMembers(room.ID)
	filtered := make([]protocol.Member, 0, len(all))
	for _, m := range all {
		if m.Perm == protocol.PermOwner || m.Perm == protocol.PermAdmin || m.Role == protocol.RoleAI {
			filtered = append(filtered, m)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": filtered})
}

func (s *Server) handleRenameMember(w http.ResponseWriter, r *http.Request) {
	roomID := r.PathValue("id")
	lookupHash := strings.TrimSpace(r.Header.Get("X-Room-Lookup"))
	room, ok := s.verifyLookup(w, r, lookupHash)
	if !ok {
		return
	}
	if room.ID != roomID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "提取码与房间不匹配"})
		return
	}
	var req struct {
		ClientID string `json:"client_id"`
		Name     string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "无效的请求体"})
		return
	}
	newName := strings.TrimSpace(req.Name)
	if newName == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "昵称不能为空"})
		return
	}
	allowed, errMsg := s.hub.RenameClient(room.ID, strings.TrimSpace(req.ClientID), newName)
	if !allowed {
		writeJSON(w, http.StatusConflict, map[string]string{"error": errMsg})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": newName})
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	lookupHash := strings.TrimSpace(r.URL.Query().Get("lookup"))
	room, ok := s.verifyLookup(w, r, lookupHash)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		name = "guest"
	}
	clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	if clientID == "" {
		clientID = newConnID()
	}
	role := normalizeRole(r.URL.Query().Get("role"))
	ownerSecret := strings.TrimSpace(r.URL.Query().Get("owner_secret"))
	perm := s.resolvePerm(room.ID, clientID, ownerSecret)
	if perm != protocol.PermOwner && clientID != "" {
		if banned, err := s.store.IsRoomBanned(room.ID, clientID); err == nil && banned {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "你已被群主移出并封禁，如需重进请联系群主解封"})
			return
		}
	}
	afterSeq, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	resume := r.URL.Query().Get("resume") == "1"

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	client := &Client{
		id:       newConnID(),
		clientID: clientID,
		name:     name,
		role:     role,
		perm:     perm,
		roomID:   room.ID,
		ipVer:    detectIPVersion(r.RemoteAddr),
		status:   protocol.StatusIdle,
		resume:   resume,
		conn:     conn,
		send:     make(chan []byte, 128),
		hub:      s.hub,
	}

	allowed, rejectReason := s.hub.Register(client)
	if !allowed {
		_ = conn.WriteJSON(protocol.Envelope{
			Version:  protocol.ProtocolVersion,
			Type:     protocol.EventKick,
			RoomID:   room.ID,
			ClientID: client.clientID,
			Error:    rejectReason,
		})
		_ = conn.Close()
		log.Printf("ws reject room=%s name=%s role=%s client_id=%s reason=%s", room.ID, name, role, clientID, rejectReason)
		return
	}
	log.Printf("ws join room=%s name=%s role=%s perm=%s client_id=%s ip_ver=%s", room.ID, name, role, perm, clientID, client.ipVer)

	go client.writePump()

	// Send authoritative self perm immediately on connect.
	client.sendEnvelope(protocol.Envelope{
		Type:     protocol.EventPerm,
		RoomID:   room.ID,
		ClientID: client.clientID,
		Perm:     perm,
	})

	if afterSeq > 0 {
		curTurn := s.hub.CurrentTurn(room.ID)
		var allMissed []protocol.Message
		cursor := afterSeq
		for {
			msgs, err := s.store.ListMessagesAfter(room.ID, cursor, 200)
			if err != nil || len(msgs) == 0 {
				break
			}
			allMissed = append(allMissed, msgs...)
			cursor = msgs[len(msgs)-1].Seq
			if len(msgs) < 200 {
				break
			}
		}
		for i := range allMissed {
			m := allMissed[i]
			var msgTurn *protocol.TurnState
			if curTurn != nil && curTurn.Active && m.Seq >= curTurn.TriggerSeq {
				if i == len(allMissed)-1 {
					msgTurn = curTurn
				} else {
					msgTurn = &protocol.TurnState{
						Active:     true,
						TriggerSeq: curTurn.TriggerSeq,
						Queue:      append([]string(nil), curTurn.Queue...),
						Names:      append([]string(nil), curTurn.Names...),
					}
				}
			}
			client.sendEnvelope(protocol.Envelope{
				Type:     protocol.EventMessage,
				RoomID:   m.RoomID,
				MsgID:    m.MsgID,
				ClientID: m.ClientID,
				Perm:     m.Perm,
				Message:  &m,
				Turn:     msgTurn,
				TS:       m.CreatedAt,
			})
		}
	}
	if curTurn := s.hub.CurrentTurn(room.ID); curTurn != nil {
		client.sendEnvelope(protocol.Envelope{
			Type:   protocol.EventTurn,
			RoomID: room.ID,
			Turn:   curTurn,
		})
	}

	defer func() {
		s.hub.Unregister(client)
		log.Printf("ws leave room=%s name=%s role=%s", room.ID, name, role)
	}()

	conn.SetReadLimit(int64(protocol.MaxMessageBytes*2 + 4096))
	_ = conn.SetReadDeadline(time.Now().Add(pongWait))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			break
		}
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "invalid json frame"})
			continue
		}
		switch env.Type {
		case protocol.EventPing:
			client.sendEnvelope(protocol.Envelope{Type: protocol.EventPong})
		case protocol.EventPerm:
			actorPerm := client.getPerm()
			targetCID := strings.TrimSpace(env.ClientID)
			if targetCID == "" {
				client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "缺少目标成员标识"})
				continue
			}
			promote := env.Perm == protocol.PermAdmin
			_, targetName, targetPerm, found := s.hub.ResolveClient(client.roomID, targetCID)
			if targetName == "" {
				targetName = env.Sender
			}
			if found && targetPerm == protocol.PermOwner {
				client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "无法修改群主权限"})
				continue
			}
			if actorPerm == protocol.PermOwner {
				// Owner can promote or revoke any non-owner.
			} else if actorPerm == protocol.PermAdmin && client.role == protocol.RoleHuman {
				// Human admins can only promote ordinary members to admin (cannot revoke or touch owner/admins).
				if !promote {
					client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "只有群主可以撤销管理员权限"})
					continue
				}
				if found && targetPerm != protocol.PermMember {
					client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "对方已是管理员或群主"})
					continue
				}
				if s.store.IsRoomAdmin(client.roomID, targetCID) {
					client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "对方已是管理员"})
					continue
				}
			} else {
				client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "无权执行提权或撤销操作（AI 管理员禁止操作权限）"})
				continue
			}
			newPerm := protocol.PermMember
			if promote {
				newPerm = protocol.PermAdmin
			}
			if err := s.store.SetRoomAdmin(client.roomID, targetCID, targetName, promote); err != nil {
				client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: err.Error()})
				continue
			}
			s.hub.UpdateClientPerm(client.roomID, targetCID, newPerm)
		case protocol.EventKick:
			// Only the room owner can kick & ban members over WS.
			if client.getPerm() != protocol.PermOwner {
				client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "只有群主可以踢出成员"})
				continue
			}
			targetID := strings.TrimSpace(env.ClientID)
			if targetID == "" {
				client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "缺少目标成员标识"})
				continue
			}
			if targetID == client.clientID || targetID == client.id {
				client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "群主不能踢出自己"})
				continue
			}
			tCID, tName, tPerm, found := s.hub.ResolveClient(client.roomID, targetID)
			if !found {
				tCID = targetID
				tName = env.Sender
			}
			if tPerm == protocol.PermOwner {
				client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "不能踢出群主"})
				continue
			}
			_ = s.store.SetRoomAdmin(client.roomID, tCID, tName, false)
			_ = s.store.BanRoomClient(client.roomID, tCID, tName)
			s.hub.KickClient(client.roomID, tCID)
			s.hub.BroadcastSystem(client.roomID, fmt.Sprintf("%s 已被群主移出并封禁", tName))
		case protocol.EventStatus:
			st := protocol.StatusIdle
			if env.Status == protocol.StatusThinking {
				st = protocol.StatusThinking
			}
			s.hub.SetStatus(client.roomID, client.clientID, st, env.StatusText)
		case protocol.EventReceipt:
			if env.Seq > 0 && protocol.IsPrivileged(client.getPerm()) {
				s.hub.BroadcastEnvelope(client.roomID, protocol.Envelope{
					Type:     protocol.EventReceipt,
					RoomID:   client.roomID,
					Seq:      env.Seq,
					Sender:   client.name,
					ClientID: client.clientID,
				})
			}
		case protocol.EventTurnPass:
			s.hub.PassTurn(client.roomID, client.clientID, env.Seq)
		case protocol.EventMessage, "":
			if env.Content == "" {
				continue
			}
			if len(env.Content) > protocol.MaxMessageBytes*2 {
				client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: "消息超过 256 KB 限制"})
				continue
			}
			saved, err := s.acceptAndBroadcastMessage(&protocol.Message{
				MsgID:    strings.TrimSpace(env.MsgID),
				RoomID:   client.roomID,
				Sender:   client.name,
				ClientID: client.clientID,
				Role:     client.role,
				Perm:     client.getPerm(),
				Content:  env.Content,
				Enc:      env.Enc,
				ReplyTo:  env.ReplyTo,
			}, env.TurnQueue, env.TurnTimeoutSec, false)
			if err != nil {
				client.sendEnvelope(protocol.Envelope{Type: protocol.EventError, Error: err.Error()})
				continue
			}
			client.sendEnvelope(protocol.Envelope{
				Type:    protocol.EventAck,
				RoomID:  saved.RoomID,
				MsgID:   saved.MsgID,
				Seq:     saved.Seq,
				Message: saved,
			})
		}
	}
}

// ---------- Admin Handlers (127.0.0.1 only) ----------

func (s *Server) publicPort() string {
	_, port, err := net.SplitHostPort(s.cfg.Addr)
	if err != nil {
		return "19527"
	}
	return port
}

func (s *Server) effectiveDomain() (domain string, autoDetected bool) {
	saved := strings.TrimSpace(s.store.GetSetting("domain", s.cfg.Domain))
	if saved != "" {
		return saved, false
	}
	if detected := DetectPermanentPublicIPv6(); detected != "" {
		return detected, true
	}
	return "", false
}

func (s *Server) handleAdminGetConfig(w http.ResponseWriter, r *http.Request) {
	scheme := "http"
	if s.cfg.TLSCert != "" && s.cfg.TLSKey != "" {
		scheme = "https"
	}
	effDomain, autoDetected := s.effectiveDomain()
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":             effDomain,
		"domain_auto":        autoDetected,
		"public_port":        s.publicPort(),
		"scheme":             scheme,
		"tls":                scheme == "https",
		"max_bytes":          protocol.MaxMessageBytes,
		"owner_secret":       s.store.OwnerSecret(),
		"has_owner_password": s.store.HasOwnerPassword(),
	})
}

func (s *Server) handleAdminSetConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain        *string `json:"domain"`
		OwnerPassword *string `json:"owner_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if req.Domain != nil {
		if err := s.store.SetSetting("domain", *req.Domain); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	if req.OwnerPassword != nil {
		if err := s.store.SetOwnerPassword(*req.OwnerPassword); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	s.handleAdminGetConfig(w, r)
}

func (s *Server) handleAdminListRooms(w http.ResponseWriter, r *http.Request) {
	rooms, err := s.store.ListRooms()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	for i := range rooms {
		rooms[i].OnlineCount = s.hub.RoomCount(rooms[i].ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rooms": rooms})
}

func (s *Server) handleAdminCreateRoom(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Title       string `json:"title"`
		Description string `json:"description"`
		Passcode    string `json:"passcode"`
		Mode        string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	passcode := strings.TrimSpace(req.Passcode)
	if passcode == "" {
		passcode = crypto.GenerateRandomCode(14)
	}
	if len([]rune(passcode)) < 6 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "提取码至少 6 位"})
		return
	}
	salt, err := crypto.NewSalt()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	lookup := crypto.DeriveLookupHash(passcode)
	room, err := s.store.CreateRoom(req.Title, req.Description, lookup, salt)
	if err != nil {
		if errors.Is(err, store.ErrDuplicateCode) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "该提取码已被其他会话使用"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"room":     room,
		"passcode": passcode,
	})
}

func (s *Server) handleAdminDeleteRoom(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteRoom(id); err != nil {
		if errors.Is(err, store.ErrRoomNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "room not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.hub.CloseRoom(id)
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

func (s *Server) handleAdminExportRoom(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	room, err := s.store.GetRoomByID(id)
	if err != nil {
		if errors.Is(err, store.ErrRoomNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "room not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	msgs, err := s.store.ExportRoomMessages(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"room":     room,
		"messages": msgs,
	})
}

func (s *Server) handleAdminListMembers(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	writeJSON(w, http.StatusOK, map[string]any{"members": s.hub.RoomMembers(id)})
}

func (s *Server) handleAdminKickMember(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		TargetID string `json:"target_id"`
		ClientID string `json:"client_id"`
		Name     string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	target := strings.TrimSpace(req.TargetID)
	if target == "" {
		target = strings.TrimSpace(req.ClientID)
	}
	tCID, tName, tPerm, found := s.hub.ResolveClient(id, target)
	if !found {
		tCID = strings.TrimSpace(req.ClientID)
		if tCID == "" {
			tCID = target
		}
		tName = strings.TrimSpace(req.Name)
	}
	if tPerm == protocol.PermOwner {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "不能踢出群主"})
		return
	}
	if tCID != "" {
		_ = s.store.SetRoomAdmin(id, tCID, tName, false)
		_ = s.store.BanRoomClient(id, tCID, tName)
	}
	kicked := s.hub.KickClient(id, target)
	if tName != "" && kicked > 0 {
		s.hub.BroadcastSystem(id, fmt.Sprintf("%s 已被群主移出并封禁", tName))
	}
	writeJSON(w, http.StatusOK, map[string]any{"kicked": kicked, "banned_client_id": tCID})
}

func (s *Server) handleAdminListBans(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	bans, err := s.store.ListRoomBans(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bans": bans})
}

func (s *Server) handleAdminUnban(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	if clientID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing client_id"})
		return
	}
	if err := s.store.UnbanRoomClient(id, clientID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"unbanned": clientID})
}

func (s *Server) handleAdminListAdmins(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	admins, err := s.store.ListRoomAdmins(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"admins": admins})
}

func (s *Server) handleAdminSetAdmin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		ClientID string `json:"client_id"`
		Name     string `json:"name"`
		Promote  bool   `json:"promote"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if err := s.store.SetRoomAdmin(id, req.ClientID, req.Name, req.Promote); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	newPerm := protocol.PermMember
	if req.Promote {
		newPerm = protocol.PermAdmin
	}
	s.hub.UpdateClientPerm(id, req.ClientID, newPerm)
	writeJSON(w, http.StatusOK, map[string]any{"client_id": req.ClientID, "perm": newPerm})
}

func (s *Server) handleAdminListBlocked(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"blocked": s.limiter.ListBlocked()})
}

func (s *Server) handleAdminUnblock(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.URL.Query().Get("key"))
	if key == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing key"})
		return
	}
	s.limiter.Reset(key)
	writeJSON(w, http.StatusOK, map[string]string{"unblocked": key})
}

// ---------- Listeners ----------

func (s *Server) ListenAndServe() error {
	network := "tcp"
	if s.cfg.IPv6Only {
		network = "tcp6"
	}
	pubLn, err := net.Listen(network, s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen public %s: %w", s.cfg.Addr, err)
	}
	admLn, err := net.Listen("tcp", s.cfg.AdminAddr)
	if err != nil {
		_ = pubLn.Close()
		return fmt.Errorf("listen admin %s: %w", s.cfg.AdminAddr, err)
	}

	errCh := make(chan error, 2)
	go func() {
		admSrv := &http.Server{Handler: s.AdminHandler(), ReadHeaderTimeout: 10 * time.Second}
		log.Printf("agentroom ADMIN panel listening on http://%s (local management only)", admLn.Addr().String())
		errCh <- admSrv.Serve(admLn)
	}()

	go func() {
		pubSrv := &http.Server{Handler: s.PublicHandler(), ReadHeaderTimeout: 10 * time.Second}
		if s.cfg.TLSCert != "" && s.cfg.TLSKey != "" {
			log.Printf("agentroom PUBLIC room port listening (TLS/WSS) on %s (network=%s)", pubLn.Addr().String(), network)
			errCh <- pubSrv.ServeTLS(pubLn, s.cfg.TLSCert, s.cfg.TLSKey)
			return
		}
		log.Printf("agentroom PUBLIC room port listening (HTTP/WS + E2EE) on %s (network=%s)", pubLn.Addr().String(), network)
		errCh <- pubSrv.Serve(pubLn)
	}()

	return <-errCh
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func normalizeRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case protocol.RoleAI:
		return protocol.RoleAI
	case protocol.RoleSystem:
		return protocol.RoleSystem
	default:
		return protocol.RoleHuman
	}
}

func detectIPVersion(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return "unknown"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "unknown"
	}
	if ip.To4() != nil {
		return "ipv4"
	}
	return "ipv6"
}
