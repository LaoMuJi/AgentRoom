package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"agentroom/internal/protocol"

	"github.com/gorilla/websocket"
)

const (
	writeWait       = 10 * time.Second
	pongWait        = 35 * time.Second
	pingPeriod      = 15 * time.Second
	aiGraceDuration = 20 * time.Second
)

type aiGraceEntry struct {
	member    protocol.Member
	joinSeq   uint64
	label     string
	expiresAt time.Time
	timer     *time.Timer
}

type Client struct {
	id       string
	clientID string
	name     string
	role     string
	perm     string
	roomID   string
	ipVer    string
	status   string
	statusAt int64
	joinSeq  uint64
	resume   bool
	conn     *websocket.Conn
	send     chan []byte
	hub      *Hub
	closed   bool
	mu       sync.Mutex
}

func newConnID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (c *Client) getPerm() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.perm
}

func (c *Client) setPerm(p string) {
	c.mu.Lock()
	c.perm = p
	c.mu.Unlock()
}

type roomTurn struct {
	state      protocol.TurnState
	generation uint64
	timer      *time.Timer
	timeout    time.Duration
}

type Hub struct {
	mu          sync.RWMutex
	nextJoinSeq uint64
	turnGen     uint64
	rooms       map[string]map[*Client]bool
	aiGrace     map[string]*aiGraceEntry
	turns       map[string]*roomTurn
}

func NewHub() *Hub {
	return &Hub{
		rooms:   make(map[string]map[*Client]bool),
		aiGrace: make(map[string]*aiGraceEntry),
		turns:   make(map[string]*roomTurn),
	}
}

func aiGraceKey(roomID, clientID string) string {
	return roomID + "|" + clientID
}

func normalizeMemberName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// Register adds c to its room atomically unless:
//   - another active client (different clientID) already uses the same name (case-insensitive);
//   - c is an AI and another active connection already uses the same clientID.
// Active checks intentionally ignore aiGrace so reconnecting AIs aren't blocked.
func (h *Hub) Register(c *Client) (bool, string) {
	cleaned, err := protocol.ValidateMemberNameForPerm(c.name, c.getPerm())
	if err != nil {
		return false, err.Error()
	}
	c.name = cleaned

	wasInGrace := false
	h.mu.Lock()
	room := h.rooms[c.roomID]
	if room == nil {
		room = make(map[*Client]bool)
		h.rooms[c.roomID] = room
	}
	normName := normalizeMemberName(c.name)
	for other := range room {
		if c.clientID != "" && other.clientID == c.clientID {
			if c.role == protocol.RoleAI {
				h.mu.Unlock()
				return false, fmt.Sprintf("检测到同身份 AI「%s」已在线，请为新会话指定不同的 --name", c.name)
			}
			continue
		}
		if normName != "" && normalizeMemberName(other.name) == normName {
			if c.role == protocol.RoleHuman && other.role == protocol.RoleHuman &&
				c.getPerm() == protocol.PermOwner && other.getPerm() == protocol.PermOwner {
				continue
			}
			h.mu.Unlock()
			return false, fmt.Sprintf("名称「%s」已被占用，请换一个昵称", c.name)
		}
	}
	if h.aiGrace == nil {
		h.aiGrace = make(map[string]*aiGraceEntry)
	}
	if c.clientID != "" {
		gk := aiGraceKey(c.roomID, c.clientID)
		if e, ok := h.aiGrace[gk]; ok {
			if e.timer != nil {
				e.timer.Stop()
			}
			c.joinSeq = e.joinSeq
			delete(h.aiGrace, gk)
			wasInGrace = true
		}
	}
	if !wasInGrace {
		h.nextJoinSeq++
		c.joinSeq = h.nextJoinSeq
		c.status = protocol.StatusIdle
		c.statusAt = time.Now().Unix()
	}
	room[c] = true
	h.mu.Unlock()

	h.BroadcastPresence(c.roomID)
	if !wasInGrace && !c.resume {
		h.BroadcastSystem(c.roomID, c.displayLabel()+" 加入了房间")
	}
	return true, ""
}

// RenameClient atomically checks name validity and uniqueness against other active clients
// in the room, then updates all active connections for clientID to newName.
func (h *Hub) RenameClient(roomID, clientID, newName string) (bool, string) {
	if clientID == "" {
		return false, "缺少 client_id"
	}

	h.mu.Lock()
	room := h.rooms[roomID]
	var affected []*Client
	oldName := ""
	actorPerm := protocol.PermMember
	for other := range room {
		if other.clientID == clientID {
			affected = append(affected, other)
			if oldName == "" {
				oldName = other.name
			}
			if other.getPerm() == protocol.PermOwner {
				actorPerm = protocol.PermOwner
			}
		}
	}
	cleaned, err := protocol.ValidateMemberNameForPerm(newName, actorPerm)
	if err != nil {
		h.mu.Unlock()
		return false, err.Error()
	}
	newName = cleaned
	normNew := normalizeMemberName(newName)
	for other := range room {
		if other.clientID == clientID {
			continue
		}
		if normalizeMemberName(other.name) == normNew {
			h.mu.Unlock()
			return false, fmt.Sprintf("名称「%s」已被占用，请换一个昵称", newName)
		}
	}
	if len(affected) == 0 {
		h.mu.Unlock()
		return true, ""
	}
	for _, c := range affected {
		c.mu.Lock()
		c.name = newName
		c.mu.Unlock()
	}
	if rt := h.turns[roomID]; rt != nil && rt.state.Active {
		for i, cid := range rt.state.Queue {
			if cid == clientID && i < len(rt.state.Names) {
				rt.state.Names[i] = newName
			}
		}
		if rt.state.CurrentClientID == clientID {
			rt.state.CurrentName = newName
		}
	}
	h.mu.Unlock()

	h.BroadcastPresence(roomID)
	if oldName != "" && oldName != newName {
		h.BroadcastSystem(roomID, fmt.Sprintf("%s 改名为 %s", oldName, newName))
	}
	return true, ""
}

func (h *Hub) Unregister(c *Client) {
	removed := false
	enterGrace := false
	h.mu.Lock()
	room := h.rooms[c.roomID]
	if room != nil {
		if _, ok := room[c]; ok {
			delete(room, c)
			c.closeSend()
			removed = true
		}
		if len(room) == 0 {
			delete(h.rooms, c.roomID)
		}
	}
	if removed && c.role == protocol.RoleAI && c.status == protocol.StatusThinking && c.clientID != "" {
		if h.aiGrace == nil {
			h.aiGrace = make(map[string]*aiGraceEntry)
		}
		gk := aiGraceKey(c.roomID, c.clientID)
		if old, ok := h.aiGrace[gk]; ok && old.timer != nil {
			old.timer.Stop()
		}
		exp := time.Now().Add(aiGraceDuration)
		roomID, clientID := c.roomID, c.clientID
		entry := &aiGraceEntry{
			member: protocol.Member{
				ID:       c.id,
				ClientID: c.clientID,
				Name:     c.name,
				Role:     c.role,
				Perm:     c.getPerm(),
				RoomID:   c.roomID,
				IPVer:    c.ipVer,
				Status:   c.status,
				StatusAt: c.statusAt,
			},
			joinSeq:   c.joinSeq,
			label:     c.displayLabel(),
			expiresAt: exp,
		}
		entry.timer = time.AfterFunc(aiGraceDuration, func() {
			h.expireAIGrace(roomID, clientID, exp)
		})
		h.aiGrace[gk] = entry
		enterGrace = true
	}
	var turnAdv *turnTransition
	if removed && !enterGrace && c.clientID != "" {
		hasOther := false
		for other := range h.rooms[c.roomID] {
			if other.clientID == c.clientID {
				hasOther = true
				break
			}
		}
		if !hasOther {
			turnAdv = h.advanceTurnIfCurrentLocked(c.roomID, c.clientID, c.name+" 已离线，自动轮到 %s")
		}
	}
	h.mu.Unlock()

	if removed {
		h.BroadcastPresence(c.roomID)
		if !enterGrace {
			h.BroadcastSystem(c.roomID, c.displayLabel()+" 离开了房间")
		}
	}
	if turnAdv != nil {
		h.emitTurnTransition(c.roomID, turnAdv)
	}
}

func (h *Hub) expireAIGrace(roomID, clientID string, expectedExpiry time.Time) {
	gk := aiGraceKey(roomID, clientID)
	var label string
	var name string
	h.mu.Lock()
	e, ok := h.aiGrace[gk]
	if !ok || !e.expiresAt.Equal(expectedExpiry) {
		h.mu.Unlock()
		return
	}
	label = e.label
	name = e.member.Name
	delete(h.aiGrace, gk)
	turnAdv := h.advanceTurnIfCurrentLocked(roomID, clientID, name+" 已离线，自动轮到 %s")
	h.mu.Unlock()

	h.BroadcastPresence(roomID)
	h.BroadcastSystem(roomID, label+" 离开了房间")
	if turnAdv != nil {
		h.emitTurnTransition(roomID, turnAdv)
	}
}

func (h *Hub) KickClient(roomID, targetID string) int {
	h.mu.Lock()
	var targets []*Client
	if room := h.rooms[roomID]; room != nil {
		for c := range room {
			if c.id == targetID || c.clientID == targetID {
				targets = append(targets, c)
			}
		}
	}
	if h.aiGrace != nil && targetID != "" {
		gk := aiGraceKey(roomID, targetID)
		if e, ok := h.aiGrace[gk]; ok {
			if e.timer != nil {
				e.timer.Stop()
			}
			delete(h.aiGrace, gk)
		}
	}
	h.mu.Unlock()

	for _, c := range targets {
		h.mu.Lock()
		c.status = protocol.StatusIdle
		h.mu.Unlock()
		c.sendEnvelope(protocol.Envelope{
			Version:  protocol.ProtocolVersion,
			Type:     protocol.EventKick,
			RoomID:   roomID,
			ClientID: c.clientID,
			Error:    "你已被群主移出并封禁，如需重进请联系群主解封",
		})
		_ = c.conn.Close()
		h.Unregister(c)
	}
	if len(targets) == 0 && targetID != "" {
		h.mu.Lock()
		turnAdv := h.advanceTurnIfCurrentLocked(roomID, targetID, "成员已移出，自动轮到 %s")
		h.mu.Unlock()
		if turnAdv != nil {
			h.emitTurnTransition(roomID, turnAdv)
		}
	}
	return len(targets)
}

// ResolveClient returns the clientID, name, and perm for an online connection matched by conn id or clientID.
func (h *Hub) ResolveClient(roomID, targetID string) (clientID, name, perm string, found bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	room := h.rooms[roomID]
	if room == nil {
		return "", "", "", false
	}
	for c := range room {
		if c.id == targetID || c.clientID == targetID {
			return c.clientID, c.name, c.getPerm(), true
		}
	}
	return "", "", "", false
}

// UpdateClientPerm dynamically updates online connections for clientID and notifies the room.
func (h *Hub) UpdateClientPerm(roomID, clientID, newPerm string) {
	h.mu.RLock()
	room := h.rooms[roomID]
	var affected []*Client
	for c := range room {
		if c.clientID == clientID && c.getPerm() != protocol.PermOwner {
			c.setPerm(newPerm)
			affected = append(affected, c)
		}
	}
	h.mu.RUnlock()

	if len(affected) > 0 {
		for _, c := range affected {
			c.sendEnvelope(protocol.Envelope{
				Type:     protocol.EventPerm,
				RoomID:   roomID,
				ClientID: clientID,
				Perm:     newPerm,
			})
		}
		label := affected[0].displayLabel()
		if newPerm == protocol.PermAdmin {
			h.BroadcastSystem(roomID, label+" 已被群主提权为管理员")
		} else {
			h.BroadcastSystem(roomID, label+" 已被撤销管理员权限")
		}
		h.BroadcastPresence(roomID)
	}
}

func (h *Hub) CloseRoom(roomID string) {
	h.mu.Lock()
	room := h.rooms[roomID]
	var targets []*Client
	for c := range room {
		targets = append(targets, c)
	}
	delete(h.rooms, roomID)
	if rt := h.turns[roomID]; rt != nil {
		if rt.timer != nil {
			rt.timer.Stop()
		}
		delete(h.turns, roomID)
	}
	h.mu.Unlock()

	for _, c := range targets {
		c.sendEnvelope(protocol.Envelope{
			Type:  protocol.EventError,
			Error: "该会话已被管理员删除",
		})
		c.closeSend()
		_ = c.conn.Close()
	}
}

func (h *Hub) SetStatus(roomID, clientID, status, statusText string) {
	h.mu.Lock()
	room := h.rooms[roomID]
	var sender string
	changed := false
	now := time.Now().Unix()
	for c := range room {
		if c.clientID == clientID {
			c.status = status
			c.statusAt = now
			sender = c.name
			changed = true
		}
	}
	if clientID != "" && h.aiGrace != nil {
		if e, ok := h.aiGrace[aiGraceKey(roomID, clientID)]; ok {
			e.member.Status = status
			e.member.StatusAt = now
			sender = e.member.Name
			changed = true
		}
	}
	h.mu.Unlock()

	if changed {
		h.BroadcastEnvelope(roomID, protocol.Envelope{
			Type:       protocol.EventStatus,
			RoomID:     roomID,
			ClientID:   clientID,
			Sender:     sender,
			Status:     status,
			StatusText: statusText,
		})
		h.BroadcastPresence(roomID)
	}
}

func (h *Hub) RoomCount(roomID string) int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	seen := make(map[string]bool, len(h.rooms[roomID]))
	count := len(h.rooms[roomID])
	for c := range h.rooms[roomID] {
		if c.clientID != "" {
			seen[c.clientID] = true
		}
	}
	for _, e := range h.aiGrace {
		if e.member.RoomID == roomID && !seen[e.member.ClientID] {
			count++
		}
	}
	return count
}

func permRank(p string) int {
	switch p {
	case protocol.PermOwner:
		return 0
	case protocol.PermAdmin:
		return 1
	default:
		return 2
	}
}

func (h *Hub) RoomMembers(roomID string) []protocol.Member {
	h.mu.RLock()
	defer h.mu.RUnlock()
	room := h.rooms[roomID]
	type entry struct {
		joinSeq uint64
		m       protocol.Member
	}
	seen := make(map[string]bool, len(room))
	entries := make([]entry, 0, len(room))
	for c := range room {
		if c.clientID != "" {
			seen[c.clientID] = true
		}
		entries = append(entries, entry{
			joinSeq: c.joinSeq,
			m: protocol.Member{
				ID:       c.id,
				ClientID: c.clientID,
				Name:     c.name,
				Role:     c.role,
				Perm:     c.getPerm(),
				RoomID:   c.roomID,
				IPVer:    c.ipVer,
				Status:   c.status,
				StatusAt: c.statusAt,
			},
		})
	}
	for _, e := range h.aiGrace {
		if e.member.RoomID == roomID && !seen[e.member.ClientID] {
			entries = append(entries, entry{
				joinSeq: e.joinSeq,
				m:       e.member,
			})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		ri, rj := permRank(entries[i].m.Perm), permRank(entries[j].m.Perm)
		if ri != rj {
			return ri < rj
		}
		return entries[i].joinSeq < entries[j].joinSeq
	})
	out := make([]protocol.Member, len(entries))
	for i, e := range entries {
		out[i] = e.m
	}
	return out
}

func (h *Hub) BroadcastEnvelope(roomID string, env protocol.Envelope) {
	env.Version = protocol.ProtocolVersion
	if env.TS.IsZero() {
		env.TS = time.Now().UTC()
	}
	data, err := json.Marshal(env)
	if err != nil {
		log.Printf("marshal envelope error: %v", err)
		return
	}
	h.mu.RLock()
	room := h.rooms[roomID]
	var slow []*Client
	for c := range room {
		if !c.trySend(data) {
			slow = append(slow, c)
		}
	}
	h.mu.RUnlock()

	for _, c := range slow {
		h.Unregister(c)
	}
}

func (h *Hub) BroadcastMessage(msg *protocol.Message, turn *protocol.TurnState) {
	h.BroadcastEnvelope(msg.RoomID, protocol.Envelope{
		Type:     protocol.EventMessage,
		RoomID:   msg.RoomID,
		MsgID:    msg.MsgID,
		ClientID: msg.ClientID,
		Perm:     msg.Perm,
		Message:  msg,
		Turn:     turn,
		TS:       msg.CreatedAt,
	})
}

func (h *Hub) BroadcastTurn(roomID string, turn *protocol.TurnState) {
	if turn == nil {
		return
	}
	h.BroadcastEnvelope(roomID, protocol.Envelope{
		Type:   protocol.EventTurn,
		RoomID: roomID,
		Turn:   turn,
	})
}

type turnTransition struct {
	state   *protocol.TurnState
	notices []string
}

func cloneTurnState(s *protocol.TurnState) *protocol.TurnState {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.Queue) > 0 {
		cp.Queue = append([]string(nil), s.Queue...)
	}
	if len(s.Names) > 0 {
		cp.Names = append([]string(nil), s.Names...)
	}
	return &cp
}

func (h *Hub) resolveAIMemberLocked(roomID, clientID string) (string, bool) {
	if clientID == "" {
		return "", false
	}
	for c := range h.rooms[roomID] {
		if c.clientID == clientID && c.role == protocol.RoleAI {
			return c.name, true
		}
	}
	if h.aiGrace != nil {
		if e, ok := h.aiGrace[aiGraceKey(roomID, clientID)]; ok && e.member.Role == protocol.RoleAI {
			return e.member.Name, true
		}
	}
	return "", false
}

// CurrentTurn returns a snapshot of the room's active turn delivery state, if any.
func (h *Hub) CurrentTurn(roomID string) *protocol.TurnState {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.turns == nil {
		return nil
	}
	rt := h.turns[roomID]
	if rt == nil || !rt.state.Active {
		return nil
	}
	return cloneTurnState(&rt.state)
}

func (h *Hub) startTurnLocked(roomID string, triggerSeq int64, queue []string, timeout time.Duration) *protocol.TurnState {
	if timeout <= 0 {
		timeout = time.Duration(protocol.DefaultTurnTimeoutSec) * time.Second
	}
	if h.turns == nil {
		h.turns = make(map[string]*roomTurn)
	}
	if cur := h.turns[roomID]; cur != nil && cur.state.Active && cur.state.TriggerSeq == triggerSeq {
		return cloneTurnState(&cur.state)
	}

	seen := make(map[string]bool, len(queue))
	var validIDs []string
	var validNames []string
	for _, rawID := range queue {
		cid := strings.TrimSpace(rawID)
		if cid == "" || seen[cid] {
			continue
		}
		name, ok := h.resolveAIMemberLocked(roomID, cid)
		if !ok {
			continue
		}
		seen[cid] = true
		validIDs = append(validIDs, cid)
		validNames = append(validNames, name)
	}
	if len(validIDs) < 2 {
		return nil
	}

	if old := h.turns[roomID]; old != nil && old.timer != nil {
		old.timer.Stop()
	}
	h.turnGen++
	gen := h.turnGen
	timeoutSec := int(timeout.Seconds())
	if timeoutSec <= 0 {
		timeoutSec = 1
	}
	rt := &roomTurn{
		generation: gen,
		timeout:    timeout,
		state: protocol.TurnState{
			Active:          true,
			TriggerSeq:      triggerSeq,
			Queue:           validIDs,
			Names:           validNames,
			Index:           0,
			CurrentClientID: validIDs[0],
			CurrentName:     validNames[0],
			TimeoutSec:      timeoutSec,
			ExpiresAt:       time.Now().Add(timeout).Unix(),
		},
	}
	rt.timer = time.AfterFunc(timeout, func() {
		h.expireTurn(roomID, gen)
	})
	h.turns[roomID] = rt
	return cloneTurnState(&rt.state)
}

func (h *Hub) advanceTurnLocked(roomID string, reasonFmt string) *turnTransition {
	if h.turns == nil {
		return nil
	}
	rt := h.turns[roomID]
	if rt == nil || !rt.state.Active {
		return nil
	}
	if rt.timer != nil {
		rt.timer.Stop()
		rt.timer = nil
	}

	var notices []string
	nextIdx := rt.state.Index + 1
	for nextIdx < len(rt.state.Queue) {
		cid := rt.state.Queue[nextIdx]
		name, ok := h.resolveAIMemberLocked(roomID, cid)
		if ok {
			rt.state.Index = nextIdx
			rt.state.CurrentClientID = cid
			rt.state.CurrentName = name
			rt.state.ExpiresAt = time.Now().Add(rt.timeout).Unix()
			h.turnGen++
			gen := h.turnGen
			rt.generation = gen
			rt.timer = time.AfterFunc(rt.timeout, func() {
				h.expireTurn(roomID, gen)
			})
			if reasonFmt != "" {
				notices = append(notices, fmt.Sprintf(reasonFmt, name))
			}
			return &turnTransition{
				state:   cloneTurnState(&rt.state),
				notices: notices,
			}
		}
		offName := cid
		if nextIdx < len(rt.state.Names) && rt.state.Names[nextIdx] != "" {
			offName = rt.state.Names[nextIdx]
		}
		notices = append(notices, fmt.Sprintf("%s 已离线，自动跳过", offName))
		nextIdx++
	}

	trigSeq := rt.state.TriggerSeq
	delete(h.turns, roomID)
	return &turnTransition{
		state: &protocol.TurnState{
			Active:     false,
			TriggerSeq: trigSeq,
		},
		notices: notices,
	}
}

func (h *Hub) advanceTurnIfCurrentLocked(roomID, clientID, reasonFmt string) *turnTransition {
	if h.turns == nil || clientID == "" {
		return nil
	}
	rt := h.turns[roomID]
	if rt == nil || !rt.state.Active || rt.state.CurrentClientID != clientID {
		return nil
	}
	return h.advanceTurnLocked(roomID, reasonFmt)
}

func (h *Hub) emitTurnTransition(roomID string, tr *turnTransition) {
	if tr == nil {
		return
	}
	for _, msg := range tr.notices {
		h.BroadcastSystem(roomID, msg)
	}
	if tr.state != nil {
		h.BroadcastTurn(roomID, tr.state)
	}
}

func (h *Hub) expireTurn(roomID string, expectedGen uint64) {
	h.mu.Lock()
	if h.turns == nil {
		h.mu.Unlock()
		return
	}
	rt := h.turns[roomID]
	if rt == nil || rt.generation != expectedGen || !rt.state.Active {
		h.mu.Unlock()
		return
	}
	timedOutName := rt.state.CurrentName
	tr := h.advanceTurnLocked(roomID, timedOutName+" 超时未回复，已自动轮到 %s")
	h.mu.Unlock()

	h.emitTurnTransition(roomID, tr)
}

// OnMessageSaved updates the room's sequential turn state when a message is saved
// and returns the TurnState snapshot to attach to that message's broadcast frame.
func (h *Hub) OnMessageSaved(msg *protocol.Message, turnQueue []string, turnTimeout time.Duration) *protocol.TurnState {
	if msg == nil {
		return nil
	}
	h.mu.Lock()
	var skippedNotices []string
	var result *protocol.TurnState

	if len(turnQueue) > 0 && (protocol.IsPrivileged(msg.Perm) || msg.Role == protocol.RoleAI) {
		if st := h.startTurnLocked(msg.RoomID, msg.Seq, turnQueue, turnTimeout); st != nil {
			result = st
		}
	}
	if result == nil {
		if tr := h.advanceTurnIfCurrentLocked(msg.RoomID, msg.ClientID, ""); tr != nil {
			result = tr.state
			skippedNotices = tr.notices
		} else if h.turns != nil {
			if cur := h.turns[msg.RoomID]; cur != nil && cur.state.Active {
				result = cloneTurnState(&cur.state)
			}
		}
	}
	h.mu.Unlock()

	for _, n := range skippedNotices {
		h.BroadcastSystem(msg.RoomID, n)
	}
	return result
}

// PassTurn advances the current turn when the active speaker re-enters watch without replying.
func (h *Hub) PassTurn(roomID, clientID string, triggerSeq int64) {
	if roomID == "" || clientID == "" {
		return
	}
	h.mu.Lock()
	if h.turns == nil {
		h.mu.Unlock()
		return
	}
	rt := h.turns[roomID]
	if rt == nil || !rt.state.Active || rt.state.CurrentClientID != clientID {
		h.mu.Unlock()
		return
	}
	if triggerSeq > 0 && rt.state.TriggerSeq != triggerSeq {
		h.mu.Unlock()
		return
	}
	tr := h.advanceTurnLocked(roomID, "")
	h.mu.Unlock()

	h.emitTurnTransition(roomID, tr)
}

func (h *Hub) BroadcastSystem(roomID, text string) {
	h.BroadcastEnvelope(roomID, protocol.Envelope{
		Type:    protocol.EventSystem,
		RoomID:  roomID,
		Content: text,
	})
}

func (h *Hub) BroadcastPresence(roomID string) {
	members := h.RoomMembers(roomID)
	h.BroadcastEnvelope(roomID, protocol.Envelope{
		Type:    protocol.EventPresence,
		RoomID:  roomID,
		Members: members,
	})
}

func (c *Client) displayLabel() string {
	switch c.getPerm() {
	case protocol.PermOwner:
		return c.name + " [群主]"
	case protocol.PermAdmin:
		if c.role == protocol.RoleAI {
			return c.name + " [AI·管理员]"
		}
		return c.name + " [管理员]"
	}
	if c.role == protocol.RoleAI {
		return c.name + " [AI]"
	}
	return c.name
}

func (c *Client) trySend(data []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return true
	}
	select {
	case c.send <- data:
		return true
	default:
		return false
	}
}

func (c *Client) closeSend() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.send)
	}
}

func (c *Client) sendEnvelope(env protocol.Envelope) {
	env.Version = protocol.ProtocolVersion
	if env.TS.IsZero() {
		env.TS = time.Now().UTC()
	}
	data, err := json.Marshal(env)
	if err != nil {
		return
	}
	c.trySend(data)
}

func (c *Client) writePump() {
	ticker := time.NewTicker(pingPeriod)
	defer func() {
		ticker.Stop()
		_ = c.conn.Close()
	}()
	for {
		select {
		case message, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, message); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}
