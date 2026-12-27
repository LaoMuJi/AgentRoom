package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"agentroom/internal/crypto"
	"agentroom/internal/protocol"

	"github.com/gorilla/websocket"
)

func TestNormalizeTurnTimeoutSec(t *testing.T) {
	cases := []struct {
		in   int
		want int
	}{
		{0, 120},
		{-5, 120},
		{10, 60},
		{60, 60},
		{300, 300},
		{1800, 1800},
		{3600, 1800},
	}
	for _, tc := range cases {
		if got := protocol.NormalizeTurnTimeoutSec(tc.in); got != tc.want {
			t.Fatalf("NormalizeTurnTimeoutSec(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func readEnvelopeOfType(t *testing.T, ch <-chan []byte, wantType string, timeout time.Duration) protocol.Envelope {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case raw := <-ch:
			var env protocol.Envelope
			if err := json.Unmarshal(raw, &env); err != nil {
				continue
			}
			if env.Type == wantType {
				return env
			}
		case <-deadline:
			t.Fatalf("timed out waiting for envelope type %q", wantType)
			return protocol.Envelope{}
		}
	}
}

func TestHubTurnAdvanceAndNoRoomBlock(t *testing.T) {
	h := NewHub()
	owner := newTestClient("o1", "cid-owner", "群主", protocol.RoleHuman, "r1")
	owner.perm = protocol.PermOwner
	aiA := newTestClient("a1", "cid-a", "Alpha", protocol.RoleAI, "r1")
	aiB := newTestClient("b1", "cid-b", "Beta", protocol.RoleAI, "r1")
	aiC := newTestClient("c1", "cid-c", "Gamma", protocol.RoleAI, "r1")

	for _, c := range []*Client{owner, aiA, aiB, aiC} {
		if ok, msg := h.Register(c); !ok {
			t.Fatalf("register %s: %s", c.name, msg)
		}
	}

	// Start turn [Alpha, Beta] on seq=10.
	st := h.OnMessageSaved(&protocol.Message{
		Seq: 10, RoomID: "r1", ClientID: owner.clientID, Role: protocol.RoleHuman, Perm: protocol.PermOwner,
	}, []string{"cid-a", "cid-b", "cid-a"}, 2*time.Minute)
	if st == nil || !st.Active || st.Index != 0 || st.CurrentClientID != "cid-a" || len(st.Queue) != 2 {
		t.Fatalf("unexpected initial turn state: %+v", st)
	}

	// Unrelated message from Gamma (cid-c) is NOT blocked and does NOT alter the turn state.
	stAfterC := h.OnMessageSaved(&protocol.Message{
		Seq: 11, RoomID: "r1", ClientID: "cid-c", Role: protocol.RoleAI, Perm: protocol.PermAdmin,
	}, nil, 0)
	if stAfterC == nil || !stAfterC.Active || stAfterC.CurrentClientID != "cid-a" || stAfterC.Index != 0 {
		t.Fatalf("unrelated AI message should keep current turn on cid-a, got %+v", stAfterC)
	}

	// Alpha replies -> advances to Beta.
	stAfterA := h.OnMessageSaved(&protocol.Message{
		Seq: 12, RoomID: "r1", ClientID: "cid-a", Role: protocol.RoleAI, Perm: protocol.PermAdmin,
	}, nil, 0)
	if stAfterA == nil || !stAfterA.Active || stAfterA.Index != 1 || stAfterA.CurrentClientID != "cid-b" {
		t.Fatalf("expected turn to advance to cid-b, got %+v", stAfterA)
	}

	// Beta replies -> turn completes (Active=false) and CurrentTurn becomes nil.
	stAfterB := h.OnMessageSaved(&protocol.Message{
		Seq: 13, RoomID: "r1", ClientID: "cid-b", Role: protocol.RoleAI, Perm: protocol.PermAdmin,
	}, nil, 0)
	if stAfterB == nil || stAfterB.Active || stAfterB.TriggerSeq != 10 {
		t.Fatalf("expected turn completed (Active=false, TriggerSeq=10), got %+v", stAfterB)
	}
	if cur := h.CurrentTurn("r1"); cur != nil {
		t.Fatalf("expected no active turn after completion, got %+v", cur)
	}
}

func TestHubTurnTimeoutAutoAdvance(t *testing.T) {
	h := NewHub()
	owner := newTestClient("o1", "cid-owner", "群主", protocol.RoleHuman, "r1")
	owner.perm = protocol.PermOwner
	aiA := newTestClient("a1", "cid-a", "Alpha", protocol.RoleAI, "r1")
	aiB := newTestClient("b1", "cid-b", "Beta", protocol.RoleAI, "r1")
	for _, c := range []*Client{owner, aiA, aiB} {
		if ok, msg := h.Register(c); !ok {
			t.Fatalf("register %s: %s", c.name, msg)
		}
	}
	// Drain initial presence/system frames.
	drainChan(aiB.send)

	st := h.OnMessageSaved(&protocol.Message{
		Seq: 20, RoomID: "r1", ClientID: owner.clientID, Role: protocol.RoleHuman, Perm: protocol.PermOwner,
	}, []string{"cid-a", "cid-b"}, 40*time.Millisecond)
	if st == nil || !st.Active || st.CurrentClientID != "cid-a" {
		t.Fatalf("unexpected start state: %+v", st)
	}

	sys := readEnvelopeOfType(t, aiB.send, protocol.EventSystem, time.Second)
	if !strings.Contains(sys.Content, "超时") {
		t.Fatalf("expected timeout system notice, got %q", sys.Content)
	}
	env := readEnvelopeOfType(t, aiB.send, protocol.EventTurn, time.Second)
	if env.Turn == nil || !env.Turn.Active || env.Turn.CurrentClientID != "cid-b" || env.Turn.Index != 1 {
		t.Fatalf("expected timeout advance to cid-b, got %+v", env.Turn)
	}
}

func TestHubTurnPassAndOfflineSkip(t *testing.T) {
	h := NewHub()
	owner := newTestClient("o1", "cid-owner", "群主", protocol.RoleHuman, "r1")
	owner.perm = protocol.PermOwner
	aiA := newTestClient("a1", "cid-a", "Alpha", protocol.RoleAI, "r1")
	aiB := newTestClient("b1", "cid-b", "Beta", protocol.RoleAI, "r1")
	aiC := newTestClient("c1", "cid-c", "Gamma", protocol.RoleAI, "r1")
	for _, c := range []*Client{owner, aiA, aiB, aiC} {
		if ok, msg := h.Register(c); !ok {
			t.Fatalf("register %s: %s", c.name, msg)
		}
	}
	st := h.OnMessageSaved(&protocol.Message{
		Seq: 30, RoomID: "r1", ClientID: owner.clientID, Role: protocol.RoleHuman, Perm: protocol.PermOwner,
	}, []string{"cid-a", "cid-b", "cid-c"}, time.Minute)
	if st == nil || st.CurrentClientID != "cid-a" {
		t.Fatalf("unexpected start: %+v", st)
	}

	// Beta goes offline cleanly while idle -> should be skipped when Alpha passes.
	h.Unregister(aiB)
	drainChan(aiC.send)

	h.PassTurn("r1", "cid-a", 30)
	env := readEnvelopeOfType(t, aiC.send, protocol.EventTurn, time.Second)
	if env.Turn == nil || !env.Turn.Active || env.Turn.CurrentClientID != "cid-c" || env.Turn.Index != 2 {
		t.Fatalf("expected pass to skip offline Beta and land on cid-c, got %+v", env.Turn)
	}
}

func TestServerWebSocketAndHTTPTurnFlow(t *testing.T) {
	srv, st := newTestServer(t)
	ts := httptest.NewServer(srv.PublicHandler())
	defer ts.Close()

	body, _ := json.Marshal(map[string]string{"title": "接力测试房", "mode": "passphrase"})
	req := httptest.NewRequest(http.MethodPost, "/api/admin/rooms", bytes.NewReader(body))
	w := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create room expected 201, got %d", w.Code)
	}
	var created struct {
		Room     protocol.Room `json:"room"`
		Passcode string        `json:"passcode"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	lookup := crypto.DeriveLookupHash(created.Passcode)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	dial := func(name, cid, role, ownerSecret string) *websocket.Conn {
		u := wsURL + "?lookup=" + lookup + "&name=" + name + "&client_id=" + cid + "&role=" + role
		if ownerSecret != "" {
			u += "&owner_secret=" + ownerSecret
		}
		c, _, err := websocket.DefaultDialer.Dial(u, nil)
		if err != nil {
			t.Fatalf("dial %s: %v", name, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	wsOwner := dial("Owner", "cid-owner", protocol.RoleHuman, st.OwnerSecret())
	wsA := dial("Alpha", "cid-a", protocol.RoleAI, "")
	wsB := dial("Beta", "cid-b", protocol.RoleAI, "")

	readUntilType := func(c *websocket.Conn, typ string) protocol.Envelope {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			_, raw, err := c.ReadMessage()
			if err != nil {
				t.Fatalf("read ws waiting for %s: %v", typ, err)
			}
			var env protocol.Envelope
			if json.Unmarshal(raw, &env) == nil && env.Type == typ {
				return env
			}
		}
	}

	// Owner sends WS message with turn_queue [cid-a, cid-b].
	if err := wsOwner.WriteJSON(protocol.Envelope{
		Version:        protocol.ProtocolVersion,
		Type:           protocol.EventMessage,
		MsgID:          "m-1",
		ClientID:       "cid-owner",
		Content:        "@Alpha @Beta 请回答",
		Enc:            false,
		TurnQueue:      []string{"cid-a", "cid-b"},
		TurnTimeoutSec: 180,
	}); err != nil {
		t.Fatalf("owner write: %v", err)
	}

	msgA := readUntilType(wsA, protocol.EventMessage)
	if msgA.Turn == nil || !msgA.Turn.Active || msgA.Turn.CurrentClientID != "cid-a" || msgA.Turn.TimeoutSec != 180 {
		t.Fatalf("Alpha expected active turn on cid-a with 180s, got %+v", msgA.Turn)
	}
	msgB := readUntilType(wsB, protocol.EventMessage)
	if msgB.Turn == nil || !msgB.Turn.Active || msgB.Turn.CurrentClientID != "cid-a" {
		t.Fatalf("Beta expected turn state on cid-a, got %+v", msgB.Turn)
	}

	// Alpha replies over HTTP POST -> Beta gets EventMessage with Turn advanced to cid-b.
	postBody, _ := json.Marshal(map[string]any{
		"sender":    "Alpha",
		"client_id": "cid-a",
		"role":      protocol.RoleAI,
		"content":   "Alpha 的观点",
		"enc":       false,
		"msg_id":    "m-a-1",
	})
	pr, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/rooms/"+created.Room.ID+"/messages", bytes.NewReader(postBody))
	pr.Header.Set("Content-Type", "application/json")
	pr.Header.Set("X-Room-Lookup", lookup)
	resp, err := http.DefaultClient.Do(pr)
	if err != nil {
		t.Fatalf("Alpha POST: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Alpha POST status = %d", resp.StatusCode)
	}

	msgB2 := readUntilType(wsB, protocol.EventMessage)
	if msgB2.Turn == nil || !msgB2.Turn.Active || msgB2.Turn.CurrentClientID != "cid-b" || msgB2.Turn.Index != 1 {
		t.Fatalf("Beta expected turn advanced to cid-b, got %+v", msgB2.Turn)
	}

	// Beta passes instead of replying -> turn ends.
	if err := wsB.WriteJSON(protocol.Envelope{
		Version: protocol.ProtocolVersion,
		Type:    protocol.EventTurnPass,
		Seq:     msgA.Message.Seq,
	}); err != nil {
		t.Fatalf("Beta pass write: %v", err)
	}
	endEnv := readUntilType(wsOwner, protocol.EventTurn)
	if endEnv.Turn == nil || endEnv.Turn.Active {
		t.Fatalf("expected turn inactive after final pass, got %+v", endEnv.Turn)
	}
}

func drainChan(ch chan []byte) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}
