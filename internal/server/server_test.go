package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"agentroom/internal/crypto"
	"agentroom/internal/protocol"
	"agentroom/internal/store"
)

func newTestServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New(Config{Addr: "[::]:19527", AdminAddr: "127.0.0.1:19528"}, st), st
}

func TestE2EERoundTrip(t *testing.T) {
	salt, err := crypto.NewSalt()
	if err != nil {
		t.Fatal(err)
	}
	code := crypto.GeneratePassphrase()
	key, err := crypto.DeriveRoomKey(code, salt)
	if err != nil {
		t.Fatal(err)
	}
	plain := "你好 Codex，帮我看下这段 `go test` 报错\n```go\nfmt.Println(\"ok\")\n```"
	ct, err := crypto.Encrypt(key, plain)
	if err != nil {
		t.Fatal(err)
	}
	got, err := crypto.Decrypt(key, ct)
	if err != nil {
		t.Fatal(err)
	}
	if got != plain {
		t.Fatalf("round-trip mismatch: got %q want %q", got, plain)
	}
}

func TestTriggerRulesPolicyB(t *testing.T) {
	cases := []struct {
		name       string
		content    string
		senderID   string
		senderRole string
		senderPerm string
		selfPerm   string
		want       bool
	}{
		{"unpromoted AI obeys owner", "@Codex 请看一下", "owner-1", protocol.RoleHuman, protocol.PermOwner, protocol.PermMember, true},
		{"unpromoted AI obeys another unpromoted AI", "@Codex 来聊聊", "ai-2", protocol.RoleAI, protocol.PermMember, protocol.PermMember, true},
		{"promoted AI obeys owner", "@Codex 请看一下", "owner-1", protocol.RoleHuman, protocol.PermOwner, protocol.PermAdmin, true},
		{"promoted AI obeys admin", "@Codex 帮我查", "admin-1", protocol.RoleHuman, protocol.PermAdmin, protocol.PermAdmin, true},
		{"AI ignores ordinary human member @direct", "@Codex 听我的", "member-1", protocol.RoleHuman, protocol.PermMember, protocol.PermAdmin, false},
		{"AI ignores ordinary human member @all", "@所有人 开会", "member-1", protocol.RoleHuman, protocol.PermMember, protocol.PermAdmin, false},
		{"promoted AI obeys owner @all", "@所有人 开会了", "owner-1", protocol.RoleHuman, protocol.PermOwner, protocol.PermAdmin, true},
		{"promoted AI obeys owner @all-agents", "@所有agent 请汇总", "owner-1", protocol.RoleHuman, protocol.PermOwner, protocol.PermAdmin, true},
		{"plain background from owner does not trigger", "大家随便聊聊", "owner-1", protocol.RoleHuman, protocol.PermOwner, protocol.PermAdmin, false},
		{"self message never triggers even when admin", "@所有人 @Codex 自己发的", "cid-codex", protocol.RoleAI, protocol.PermAdmin, protocol.PermAdmin, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := protocol.IsTriggered(tc.content, tc.senderID, tc.senderRole, tc.senderPerm, "cid-codex", "Codex", protocol.RoleAI, tc.selfPerm)
			if got != tc.want {
				t.Fatalf("IsTriggered(%q) = %v, want %v", tc.content, got, tc.want)
			}
		})
	}
}

func TestAuthorityAntiSpoofingAndAdminLifecycle(t *testing.T) {
	srv, st := newTestServer(t)

	// Create room via admin API
	body, _ := json.Marshal(map[string]string{"title": "权限测试房", "mode": "passphrase"})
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

	// 1. Ordinary member tries to spoof owner_secret -> gets member
	jb, _ := json.Marshal(map[string]string{
		"lookup_hash":  lookup,
		"client_id":    "cid-guest",
		"owner_secret": "fake-secret",
	})
	jr := httptest.NewRequest(http.MethodPost, "/api/join", bytes.NewReader(jb))
	jw := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(jw, jr)
	var jResp struct{ SelfPerm string `json:"self_perm"` }
	_ = json.Unmarshal(jw.Body.Bytes(), &jResp)
	if jResp.SelfPerm != protocol.PermMember {
		t.Fatalf("spoofed join expected member, got %s", jResp.SelfPerm)
	}

	// 2. Real owner_secret -> gets owner
	ob, _ := json.Marshal(map[string]string{
		"lookup_hash":  lookup,
		"client_id":    "cid-owner",
		"owner_secret": st.OwnerSecret(),
	})
	or := httptest.NewRequest(http.MethodPost, "/api/join", bytes.NewReader(ob))
	ow := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(ow, or)
	var oResp struct{ SelfPerm string `json:"self_perm"` }
	_ = json.Unmarshal(ow.Body.Bytes(), &oResp)
	if oResp.SelfPerm != protocol.PermOwner {
		t.Fatalf("owner join expected owner, got %s", oResp.SelfPerm)
	}

	// 3. Posted message by guest trying to claim perm=owner in JSON is authoritatively stamped as member
	mb, _ := json.Marshal(map[string]any{
		"sender":    "群主冒充者",
		"client_id": "cid-guest",
		"role":      "human",
		"perm":      "owner",
		"content":   "fake",
		"enc":       false,
	})
	mr := httptest.NewRequest(http.MethodPost, "/api/rooms/"+created.Room.ID+"/messages", bytes.NewReader(mb))
	mr.Header.Set("X-Room-Lookup", lookup)
	mw := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(mw, mr)
	if mw.Code != http.StatusCreated {
		t.Fatalf("post message expected 201, got %d", mw.Code)
	}
	var saved protocol.Message
	_ = json.Unmarshal(mw.Body.Bytes(), &saved)
	if saved.Perm != protocol.PermMember {
		t.Fatalf("spoofed message expected perm=member, got %s", saved.Perm)
	}

	// 4. Promote AI via admin API -> resolvePerm returns admin; revoke -> returns member
	pb, _ := json.Marshal(map[string]any{"client_id": "cid-ai", "name": "Codex", "promote": true})
	pr := httptest.NewRequest(http.MethodPost, "/api/admin/rooms/"+created.Room.ID+"/admins", bytes.NewReader(pb))
	pw := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(pw, pr)
	if pw.Code != http.StatusOK {
		t.Fatalf("promote expected 200, got %d", pw.Code)
	}
	if got := srv.resolvePerm(created.Room.ID, "cid-ai", ""); got != protocol.PermAdmin {
		t.Fatalf("promoted AI expected admin, got %s", got)
	}

	rb, _ := json.Marshal(map[string]any{"client_id": "cid-ai", "name": "Codex", "promote": false})
	rr := httptest.NewRequest(http.MethodPost, "/api/admin/rooms/"+created.Room.ID+"/admins", bytes.NewReader(rb))
	rw := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(rw, rr)
	if got := srv.resolvePerm(created.Room.ID, "cid-ai", ""); got != protocol.PermMember {
		t.Fatalf("revoked AI expected member, got %s", got)
	}
}

func TestDualPortIsolationAndRateLimit(t *testing.T) {
	srv, _ := newTestServer(t)

	for _, p := range []string{"/api/admin/rooms", "/api/rooms"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		w := httptest.NewRecorder()
		srv.PublicHandler().ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on public %s, got %d", p, w.Code)
		}
	}

	body, _ := json.Marshal(map[string]string{"title": "测试房", "mode": "passphrase"})
	req := httptest.NewRequest(http.MethodPost, "/api/admin/rooms", bytes.NewReader(body))
	w := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create room expected 201, got %d: %s", w.Code, w.Body.String())
	}
	var created struct {
		Room     protocol.Room `json:"room"`
		Passcode string        `json:"passcode"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)

	badHash := crypto.DeriveLookupHash("wrong-passcode-123")
	for i := 1; i <= 5; i++ {
		jb, _ := json.Marshal(map[string]string{"lookup_hash": badHash})
		r := httptest.NewRequest(http.MethodPost, "/api/join", bytes.NewReader(jb))
		r.RemoteAddr = "[2001:db8:abcd:1::" + string(rune('0'+i)) + "]:50000"
		rw := httptest.NewRecorder()
		srv.PublicHandler().ServeHTTP(rw, r)
		if rw.Code != http.StatusNotFound {
			t.Fatalf("attempt %d expected 404, got %d", i, rw.Code)
		}
	}
	jb, _ := json.Marshal(map[string]string{"lookup_hash": badHash})
	r := httptest.NewRequest(http.MethodPost, "/api/join", bytes.NewReader(jb))
	r.RemoteAddr = "[2001:db8:abcd:1::9999]:50001"
	rw := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rw, r)
	if rw.Code != http.StatusTooManyRequests {
		t.Fatalf("6th attempt expected 429, got %d", rw.Code)
	}

	blocked := srv.limiter.ListBlocked()
	if len(blocked) != 1 || blocked[0].Key != "2001:db8:abcd:1::/64" {
		t.Fatalf("unexpected blocked list: %+v", blocked)
	}
	unblockReq := httptest.NewRequest(http.MethodDelete, "/api/admin/ratelimit?key=2001:db8:abcd:1::/64", nil)
	uw := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(uw, unblockReq)
	if uw.Code != http.StatusOK {
		t.Fatalf("unblock expected 200, got %d", uw.Code)
	}

	goodHash := crypto.DeriveLookupHash(created.Passcode)
	gb, _ := json.Marshal(map[string]string{"lookup_hash": goodHash})
	gr := httptest.NewRequest(http.MethodPost, "/api/join", bytes.NewReader(gb))
	gr.RemoteAddr = "[2001:db8:abcd:1::42]:50002"
	gw := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(gw, gr)
	if gw.Code != http.StatusOK {
		t.Fatalf("valid join expected 200, got %d: %s", gw.Code, gw.Body.String())
	}

	syncReq := httptest.NewRequest(http.MethodGet, "/api/rooms/"+created.Room.ID+"/messages", nil)
	syncReq.Header.Set("X-Room-Lookup", goodHash)
	syncReq.RemoteAddr = "[2001:db8:abcd:1::42]:50002"
	sw := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(sw, syncReq)
	if sw.Code != http.StatusOK {
		t.Fatalf("sync expected 200, got %d", sw.Code)
	}
	var syncResp struct {
		Messages []protocol.Message `json:"messages"`
	}
	_ = json.Unmarshal(sw.Body.Bytes(), &syncResp)
	if len(syncResp.Messages) != 0 {
		t.Fatalf("expected 0 messages without after cursor, got %d", len(syncResp.Messages))
	}
}

func TestKickBanAndPermissionBoundaries(t *testing.T) {
	srv, _ := newTestServer(t)

	body, _ := json.Marshal(map[string]string{"title": "封禁边界房", "mode": "passphrase"})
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
	roomID := created.Room.ID

	// Promote cid-human-admin and cid-ai-admin via admin API.
	for _, m := range []struct {
		cid  string
		name string
	}{
		{"cid-human-admin", "HumanAdmin"},
		{"cid-ai-admin", "AIAdmin"},
	} {
		pb, _ := json.Marshal(map[string]any{"client_id": m.cid, "name": m.name, "promote": true})
		pr := httptest.NewRequest(http.MethodPost, "/api/admin/rooms/"+roomID+"/admins", bytes.NewReader(pb))
		pw := httptest.NewRecorder()
		srv.AdminHandler().ServeHTTP(pw, pr)
		if pw.Code != http.StatusOK {
			t.Fatalf("promote %s failed: %d %s", m.cid, pw.Code, pw.Body.String())
		}
	}

	// Kick cid-ai-admin via admin API: must revoke admin AND ban client_id.
	kb, _ := json.Marshal(map[string]string{"target_id": "cid-ai-admin", "client_id": "cid-ai-admin", "name": "AIAdmin"})
	kr := httptest.NewRequest(http.MethodPost, "/api/admin/rooms/"+roomID+"/kick", bytes.NewReader(kb))
	kw := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(kw, kr)
	if kw.Code != http.StatusOK {
		t.Fatalf("kick expected 200, got %d: %s", kw.Code, kw.Body.String())
	}

	// Verify admin privilege was revoked.
	if srv.store.IsRoomAdmin(roomID, "cid-ai-admin") {
		t.Fatalf("expected kicked client admin revoked")
	}

	// Verify /api/join returns 403 while banned.
	jb, _ := json.Marshal(map[string]string{"lookup_hash": lookup, "client_id": "cid-ai-admin"})
	jr := httptest.NewRequest(http.MethodPost, "/api/join", bytes.NewReader(jb))
	jw := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(jw, jr)
	if jw.Code != http.StatusForbidden {
		t.Fatalf("banned join expected 403, got %d: %s", jw.Code, jw.Body.String())
	}

	// Verify bans list contains cid-ai-admin.
	lr := httptest.NewRequest(http.MethodGet, "/api/admin/rooms/"+roomID+"/bans", nil)
	lw := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(lw, lr)
	if lw.Code != http.StatusOK {
		t.Fatalf("list bans expected 200, got %d", lw.Code)
	}
	var bansResp struct {
		Bans []protocol.RoomBan `json:"bans"`
	}
	_ = json.Unmarshal(lw.Body.Bytes(), &bansResp)
	if len(bansResp.Bans) != 1 || bansResp.Bans[0].ClientID != "cid-ai-admin" {
		t.Fatalf("unexpected bans list: %+v", bansResp.Bans)
	}

	// Unban and verify join succeeds again (as unprivileged member).
	ur := httptest.NewRequest(http.MethodDelete, "/api/admin/rooms/"+roomID+"/bans?client_id=cid-ai-admin", nil)
	uw := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(uw, ur)
	if uw.Code != http.StatusOK {
		t.Fatalf("unban expected 200, got %d", uw.Code)
	}
	jr2 := httptest.NewRequest(http.MethodPost, "/api/join", bytes.NewReader(jb))
	jw2 := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(jw2, jr2)
	if jw2.Code != http.StatusOK {
		t.Fatalf("unbanned join expected 200, got %d: %s", jw2.Code, jw2.Body.String())
	}
	var joinResp struct {
		SelfPerm string `json:"self_perm"`
	}
	_ = json.Unmarshal(jw2.Body.Bytes(), &joinResp)
	if joinResp.SelfPerm != protocol.PermMember {
		t.Fatalf("expected unbanned client to rejoin as member, got %q", joinResp.SelfPerm)
	}
}

func TestOwnerRemoteLoginAnd24hRateLimit(t *testing.T) {
	srv, _ := newTestServer(t)

	if RateLimitWindow != 24*time.Hour {
		t.Fatalf("expected RateLimitWindow 24h, got %v", RateLimitWindow)
	}

	body, _ := json.Marshal(map[string]string{"title": "远程群主房", "mode": "passphrase"})
	req := httptest.NewRequest(http.MethodPost, "/api/admin/rooms", bytes.NewReader(body))
	w := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(w, req)
	var created struct {
		Room     protocol.Room `json:"room"`
		Passcode string        `json:"passcode"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	lookup := crypto.DeriveLookupHash(created.Passcode)
	roomID := created.Room.ID

	sb, _ := json.Marshal(map[string]any{"owner_password": "1234567"})
	sr := httptest.NewRequest(http.MethodPost, "/api/admin/config", bytes.NewReader(sb))
	sw := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(sw, sr)
	if sw.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short owner password, got %d", sw.Code)
	}

	goodPw := "OwnerPass!2026"
	gb, _ := json.Marshal(map[string]any{"owner_password": goodPw})
	gr := httptest.NewRequest(http.MethodPost, "/api/admin/config", bytes.NewReader(gb))
	gw := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(gw, gr)
	if gw.Code != http.StatusOK {
		t.Fatalf("set owner password expected 200, got %d: %s", gw.Code, gw.Body.String())
	}

	for i := 1; i <= 5; i++ {
		lb, _ := json.Marshal(map[string]string{
			"lookup_hash": lookup,
			"client_id":   "remote-phone",
			"password":    "wrong-password",
		})
		lr := httptest.NewRequest(http.MethodPost, "/api/rooms/"+roomID+"/owner-login", bytes.NewReader(lb))
		lr.RemoteAddr = "203.0.113.10:40000"
		lw := httptest.NewRecorder()
		srv.PublicHandler().ServeHTTP(lw, lr)
		if lw.Code != http.StatusForbidden {
			t.Fatalf("attempt %d expected 403, got %d: %s", i, lw.Code, lw.Body.String())
		}
	}
	lb, _ := json.Marshal(map[string]string{
		"lookup_hash": lookup,
		"client_id":   "remote-phone",
		"password":    goodPw,
	})
	lr := httptest.NewRequest(http.MethodPost, "/api/rooms/"+roomID+"/owner-login", bytes.NewReader(lb))
	lr.RemoteAddr = "203.0.113.10:40001"
	lw := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(lw, lr)
	if lw.Code != http.StatusTooManyRequests {
		t.Fatalf("6th attempt expected 429, got %d: %s", lw.Code, lw.Body.String())
	}

	lr2 := httptest.NewRequest(http.MethodPost, "/api/rooms/"+roomID+"/owner-login", bytes.NewReader(lb))
	lr2.RemoteAddr = "203.0.113.20:40002"
	lw2 := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(lw2, lr2)
	if lw2.Code != http.StatusOK {
		t.Fatalf("valid owner-login expected 200, got %d: %s", lw2.Code, lw2.Body.String())
	}
	var resp struct {
		Perm       string `json:"perm"`
		OwnerToken string `json:"owner_token"`
	}
	_ = json.Unmarshal(lw2.Body.Bytes(), &resp)
	if resp.Perm != protocol.PermOwner || resp.OwnerToken == "" {
		t.Fatalf("unexpected owner-login response: %+v", resp)
	}
}

func TestListMessagesBeforePaginationAndSchemeABoundary(t *testing.T) {
	srv, st := newTestServer(t)

	body, _ := json.Marshal(map[string]string{"title": "上翻分页房", "mode": "passphrase"})
	req := httptest.NewRequest(http.MethodPost, "/api/admin/rooms", bytes.NewReader(body))
	w := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(w, req)
	var created struct {
		Room     protocol.Room `json:"room"`
		Passcode string        `json:"passcode"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	lookup := crypto.DeriveLookupHash(created.Passcode)
	roomID := created.Room.ID

	// Save 6 messages (seqs 1..6).
	var seqs []int64
	for i := 1; i <= 6; i++ {
		saved, err := st.SaveMessage(&protocol.Message{
			RoomID:  roomID,
			Sender:  "tester",
			Role:    protocol.RoleHuman,
			Perm:    protocol.PermMember,
			Content: "msg",
			Enc:     false,
		})
		if err != nil {
			t.Fatalf("save msg %d: %v", i, err)
		}
		seqs = append(seqs, saved.Seq)
	}

	// Scheme A boundary: join_seq = seqs[1] (seq 2), fetch before seqs[5]+1 (after seq 6), limit 2 -> expects [seqs[4], seqs[5]]
	r1 := httptest.NewRequest(http.MethodGet, "/api/rooms/"+roomID+"/messages?before="+
		"999999&after="+jsonNum(seqs[1])+"&limit=2", nil)
	r1.Header.Set("X-Room-Lookup", lookup)
	w1 := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(w1, r1)
	if w1.Code != http.StatusOK {
		t.Fatalf("page 1 expected 200, got %d: %s", w1.Code, w1.Body.String())
	}
	var p1 struct {
		Messages []protocol.Message `json:"messages"`
	}
	_ = json.Unmarshal(w1.Body.Bytes(), &p1)
	if len(p1.Messages) != 2 || p1.Messages[0].Seq != seqs[4] || p1.Messages[1].Seq != seqs[5] {
		t.Fatalf("unexpected page 1: %+v (want %d,%d)", p1.Messages, seqs[4], seqs[5])
	}

	// Next page older than p1[0].Seq, still strictly > seqs[1] -> expects [seqs[2], seqs[3]]
	r2 := httptest.NewRequest(http.MethodGet, "/api/rooms/"+roomID+"/messages?before="+
		jsonNum(p1.Messages[0].Seq)+"&after="+jsonNum(seqs[1])+"&limit=10", nil)
	r2.Header.Set("X-Room-Lookup", lookup)
	w2 := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(w2, r2)
	var p2 struct {
		Messages []protocol.Message `json:"messages"`
	}
	_ = json.Unmarshal(w2.Body.Bytes(), &p2)
	if len(p2.Messages) != 2 || p2.Messages[0].Seq != seqs[2] || p2.Messages[1].Seq != seqs[3] {
		t.Fatalf("unexpected page 2 (must exclude <= join_seq): %+v (want %d,%d)", p2.Messages, seqs[2], seqs[3])
	}
}

func jsonNum(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
