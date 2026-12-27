package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentroom/internal/crypto"
	"agentroom/internal/protocol"
	"agentroom/internal/server"
	"agentroom/internal/store"

	"github.com/gorilla/websocket"
)

func TestTurnTrackerGatingAndDedup(t *testing.T) {
	tr := newTurnTracker()
	turnStep0 := &protocol.TurnState{
		Active:          true,
		TriggerSeq:      10,
		Queue:           []string{"cid-a", "cid-b"},
		Names:           []string{"Alpha", "Beta"},
		Index:           0,
		CurrentClientID: "cid-a",
		CurrentName:     "Alpha",
		TimeoutSec:      120,
	}
	origMsg := decodedMsg{
		Seq:      10,
		Sender:   "群主",
		ClientID: "cid-owner",
		Role:     protocol.RoleHuman,
		Perm:     protocol.PermOwner,
		Content:  "@Alpha @Beta 请顺序评估",
	}

	// Alpha (index 0) triggers immediately on seq=10.
	trA := newTurnTracker()
	if trig, at := trA.shouldTriggerOnMessage(origMsg, turnStep0, "cid-a", "Alpha", protocol.RoleAI, protocol.PermAdmin); !trig || at == nil {
		t.Fatalf("expected Alpha to trigger on turn step 0")
	}

	// Beta (index 1) stays silent on seq=10 and defers it.
	if trig, _ := tr.shouldTriggerOnMessage(origMsg, turnStep0, "cid-b", "Beta", protocol.RoleAI, protocol.PermAdmin); trig {
		t.Fatalf("expected Beta NOT to trigger on turn step 0")
	}
	if _, ok := tr.deferred[10]; !ok {
		t.Fatalf("expected Beta to store seq=10 in deferred map")
	}

	// Unqueued AI Gamma (cid-c) ignores seq=10, but triggers normally on later message seq=11.
	trC := newTurnTracker()
	if trig, _ := trC.shouldTriggerOnMessage(origMsg, turnStep0, "cid-c", "Gamma", protocol.RoleAI, protocol.PermAdmin); trig {
		t.Fatalf("expected unqueued Gamma NOT to trigger on seq=10")
	}
	msg11 := decodedMsg{
		Seq:      11,
		Sender:   "群主",
		ClientID: "cid-owner",
		Role:     protocol.RoleHuman,
		Perm:     protocol.PermOwner,
		Content:  "@Gamma 顺便帮我看下日志",
	}
	if trig, _ := trC.shouldTriggerOnMessage(msg11, turnStep0, "cid-c", "Gamma", protocol.RoleAI, protocol.PermAdmin); !trig {
		t.Fatalf("expected Gamma to trigger normally on subsequent seq=11")
	}

	// Alpha replies on seq=12 (even with @Beta in text), advancing turn to Beta (index 1).
	turnStep1 := &protocol.TurnState{
		Active:          true,
		TriggerSeq:      10,
		Queue:           []string{"cid-a", "cid-b"},
		Names:           []string{"Alpha", "Beta"},
		Index:           1,
		CurrentClientID: "cid-b",
		CurrentName:     "Beta",
		TimeoutSec:      120,
	}
	reply12 := decodedMsg{
		Seq:      12,
		Sender:   "Alpha",
		ClientID: "cid-a",
		Role:     protocol.RoleAI,
		Perm:     protocol.PermAdmin,
		Content:  "我的看法如下，@Beta 请补充",
	}
	if trig, at := tr.shouldTriggerOnMessage(reply12, turnStep1, "cid-b", "Beta", protocol.RoleAI, protocol.PermAdmin); !trig || at == nil || at.Index != 1 {
		t.Fatalf("expected Beta to trigger once on Alpha handoff msg, got trig=%v at=%+v", trig, at)
	}

	// Duplicate EventTurn for the same (TriggerSeq=10, Index=1) must NOT double-trigger Beta.
	if _, _, wake := tr.onTurnEvent(turnStep1, "cid-b", nil); wake {
		t.Fatalf("expected duplicate EventTurn for (10, 1) to be ignored")
	}
}

func TestTurnTrackerTimeoutFallback(t *testing.T) {
	tr := newTurnTracker()
	turnStep0 := &protocol.TurnState{
		Active:          true,
		TriggerSeq:      20,
		Queue:           []string{"cid-a", "cid-b"},
		Names:           []string{"Alpha", "Beta"},
		Index:           0,
		CurrentClientID: "cid-a",
	}
	origMsg := decodedMsg{
		Seq:      20,
		Sender:   "群主",
		ClientID: "cid-owner",
		Role:     protocol.RoleHuman,
		Perm:     protocol.PermOwner,
		Content:  "@Alpha @Beta 轮流说",
	}
	if trig, _ := tr.shouldTriggerOnMessage(origMsg, turnStep0, "cid-b", "Beta", protocol.RoleAI, protocol.PermAdmin); trig {
		t.Fatal("Beta should defer on step 0")
	}

	bg := []decodedMsg{
		origMsg,
		{Seq: 21, Sender: "群主", ClientID: "cid-owner", Content: "补充背景"},
	}
	turnStep1 := &protocol.TurnState{
		Active:          true,
		TriggerSeq:      20,
		Queue:           []string{"cid-a", "cid-b"},
		Names:           []string{"Alpha", "Beta"},
		Index:           1,
		CurrentClientID: "cid-b",
	}
	trig, nextBg, wake := tr.onTurnEvent(turnStep1, "cid-b", bg)
	if !wake || trig.Seq != 20 || !trig.Triggered {
		t.Fatalf("expected timeout fallback to wake Beta on seq=20, got wake=%v trig=%+v", wake, trig)
	}
	if len(nextBg) != 1 || nextBg[0].Seq != 21 {
		t.Fatalf("expected original seq=20 stripped from bgBuffer leaving seq=21, got %+v", nextBg)
	}
}

func TestMCPTurnSequentialAndAutoPass(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())

	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer st.Close()
	srv := server.New(server.Config{Addr: "127.0.0.1:0", AdminAddr: "127.0.0.1:0"}, st)
	ts := httptest.NewServer(srv.PublicHandler())
	defer ts.Close()

	// Create room.
	reqBody, _ := json.Marshal(map[string]string{"title": "MCP接力房", "mode": "passphrase"})
	req := httptest.NewRequest(http.MethodPost, "/api/admin/rooms", bytes.NewReader(reqBody))
	w := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(w, req)
	var created struct {
		Room     protocol.Room `json:"room"`
		Passcode string        `json:"passcode"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	lookup := crypto.DeriveLookupHash(created.Passcode)

	mcp := newMCPServer(mcpDefaults{URL: ts.URL, Code: created.Passcode})
	defer mcp.Close()

	cfgA, httpBase, wsBase, cfgPathA, err := mcp.resolveArgs("Alpha", ts.URL, created.Passcode)
	if err != nil {
		t.Fatalf("resolveArgs A: %v", err)
	}
	cfgB, _, _, cfgPathB, err := mcp.resolveArgs("Beta", ts.URL, created.Passcode)
	if err != nil {
		t.Fatalf("resolveArgs B: %v", err)
	}

	sessA, err := mcp.pool.getOrStart(cfgA, httpBase, wsBase, cfgPathA, lookup, 20)
	if err != nil {
		t.Fatalf("start sessA: %v", err)
	}
	sessB, err := mcp.pool.getOrStart(cfgB, httpBase, wsBase, cfgPathB, lookup, 20)
	if err != nil {
		t.Fatalf("start sessB: %v", err)
	}
	if status, msg := sessA.waitConnected(3 * time.Second); status != "online" {
		t.Fatalf("sessA connect: %s %s", status, msg)
	}
	if status, msg := sessB.waitConnected(3 * time.Second); status != "online" {
		t.Fatalf("sessB connect: %s %s", status, msg)
	}

	// Owner connects via WS and sends sequential turn [Alpha, Beta].
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws?lookup=" + lookup + "&name=Owner&client_id=cid-owner&role=human&owner_secret=" + st.OwnerSecret()
	wsOwner, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial owner: %v", err)
	}
	defer wsOwner.Close()

	key, err := crypto.DeriveRoomKey(created.Passcode, sessA.info.Salt)
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	cipher, err := crypto.Encrypt(key, "@Alpha @Beta 请顺序回复")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := wsOwner.WriteJSON(protocol.Envelope{
		Version:        protocol.ProtocolVersion,
		Type:           protocol.EventMessage,
		MsgID:          "owner-1",
		ClientID:       "cid-owner",
		Content:        cipher,
		Enc:            true,
		TurnQueue:      []string{cfgA.ClientID, cfgB.ClientID},
		TurnTimeoutSec: 120,
	}); err != nil {
		t.Fatalf("owner write: %v", err)
	}

	// Alpha must wake up immediately.
	resA := sessA.waitTrigger(3 * time.Second)
	if resA["triggered"] != true {
		t.Fatalf("expected Alpha triggered, got %+v", resA)
	}
	// Beta must NOT wake up yet.
	resB := sessB.waitTrigger(200 * time.Millisecond)
	if resB["status"] != "timeout" {
		t.Fatalf("expected Beta waiting (timeout), got %+v", resB)
	}

	// Alpha calls watch again WITHOUT sending -> auto-passes turn to Beta!
	go func() {
		_ = sessA.waitTrigger(300 * time.Millisecond)
	}()
	resB2 := sessB.waitTrigger(3 * time.Second)
	if resB2["triggered"] != true {
		t.Fatalf("expected Beta triggered after Alpha re-watched without sending, got %+v", resB2)
	}
}
