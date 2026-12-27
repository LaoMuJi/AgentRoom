package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentroom/internal/crypto"
	"agentroom/internal/protocol"
	"agentroom/internal/server"
	"agentroom/internal/store"
)

func setTestHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("USERPROFILE", dir)
	t.Setenv("HOME", dir)
	return dir
}

func newRelayIntegrationEnv(t *testing.T) (*httptest.Server, *mcpServer, *httptest.Server, string, string) {
	t.Helper()
	setTestHome(t)

	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	code := "cedar-cloud-lotus-4821"
	salt, err := crypto.NewSalt()
	if err != nil {
		t.Fatal(err)
	}
	lookup := crypto.DeriveLookupHash(code)
	room, err := st.CreateRoom("TestRoom", "desc", lookup, salt)
	if err != nil {
		t.Fatalf("create room: %v", err)
	}

	chatSrv := server.New(server.Config{Addr: "127.0.0.1:0", AdminAddr: "127.0.0.1:0"}, st)
	chatTS := httptest.NewServer(chatSrv.PublicHandler())
	t.Cleanup(chatTS.Close)

	relay := newMCPServer(mcpDefaults{})
	t.Cleanup(relay.Close)
	relayTS := httptest.NewServer(relay.httpHandler())
	t.Cleanup(relayTS.Close)

	return chatTS, relay, relayTS, code, room.ID
}

func TestLocalGuardBlocksBrowserOriginAndChecksToken(t *testing.T) {
	setTestHome(t)
	called := false
	srv := newMCPServer(mcpDefaults{})
	srv.relayMeta = &relayRuntimeMeta{
		RelayToken: "secret-token-123",
		OnShutdown: func() { called = true },
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.httpHandler())
	defer ts.Close()

	// Cross-origin browser request must be rejected.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/local/whoami?name=Tester", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Origin header, got %d", resp.StatusCode)
	}

	// Sec-Fetch-Site must also be rejected.
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/local/whoami?name=Tester", nil)
	req2.Header.Set("Sec-Fetch-Site", "cross-site")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site header, got %d", resp2.StatusCode)
	}

	// Shutdown with wrong token must be rejected.
	reqBad, _ := http.NewRequest(http.MethodPost, ts.URL+"/local/shutdown", strings.NewReader(`{}`))
	reqBad.Header.Set("X-Relay-Token", "wrong")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong relay token, got %d", respBad.StatusCode)
	}

	// Shutdown with valid token succeeds.
	reqGood, _ := http.NewRequest(http.MethodPost, ts.URL+"/local/shutdown", strings.NewReader(`{}`))
	reqGood.Header.Set("X-Relay-Token", "secret-token-123")
	respGood, err := http.DefaultClient.Do(reqGood)
	if err != nil {
		t.Fatal(err)
	}
	respGood.Body.Close()
	if respGood.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid shutdown, got %d", respGood.StatusCode)
	}
	time.Sleep(80 * time.Millisecond)
	if !called {
		t.Fatal("expected OnShutdown callback to be invoked")
	}
}

func TestLocalRelayWatchSendPlaintextAndStaleGuard(t *testing.T) {
	chatTS, _, relayTS, code, roomID := newRelayIntegrationEnv(t)

	agentName := "Codex-Fast"
	peerName := "Opus-Slow"
	qBase := "url=" + url.QueryEscape(chatTS.URL) + "&code=" + url.QueryEscape(code)

	// 1. Check /local/members before joining.
	resp, err := http.Get(relayTS.URL + "/local/members?" + qBase + "&name=" + url.QueryEscape(agentName))
	if err != nil {
		t.Fatalf("members GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("members status = %d", resp.StatusCode)
	}

	// 2. Start /local/watch for agentName in goroutine.
	type watchOut struct {
		Status  string     `json:"status"`
		Trigger decodedMsg `json:"trigger"`
	}
	watchCh := make(chan watchOut, 1)
	go func() {
		r, err := http.Get(relayTS.URL + "/local/watch?" + qBase + "&name=" + url.QueryEscape(agentName) + "&timeout_sec=10")
		if err != nil {
			return
		}
		defer r.Body.Close()
		var out watchOut
		_ = json.NewDecoder(r.Body).Decode(&out)
		watchCh <- out
	}()

	// Wait briefly until agentName appears online in /local/members.
	deadline := time.Now().Add(3 * time.Second)
	online := false
	for time.Now().Before(deadline) {
		r, err := http.Get(relayTS.URL + "/local/members?" + qBase + "&name=" + url.QueryEscape(peerName))
		if err == nil {
			var mr struct {
				Members []protocol.Member `json:"members"`
			}
			_ = json.NewDecoder(r.Body).Decode(&mr)
			r.Body.Close()
			for _, m := range mr.Members {
				if m.Name == agentName {
					online = true
					break
				}
			}
			if online {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !online {
		t.Fatal("agent did not come online in time")
	}

	// 3. Peer sends an @mention via /local/send using raw text/plain + tricky characters (like curl --data-binary @-).
	rawBody := "@" + agentName + " 请看这段包含 \"双引号\"、$变量 和\n多行换行的内容"
	sendReq, _ := http.NewRequest(
		http.MethodPost,
		relayTS.URL+"/local/send?"+qBase+"&name="+url.QueryEscape(peerName),
		bytes.NewBufferString(rawBody),
	)
	sendReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sendResp, err := http.DefaultClient.Do(sendReq)
	if err != nil {
		t.Fatalf("peer send: %v", err)
	}
	var sendRes map[string]any
	_ = json.NewDecoder(sendResp.Body).Decode(&sendRes)
	sendResp.Body.Close()
	if sendRes["ok"] != true {
		t.Fatalf("peer send failed: %+v", sendRes)
	}

	// 4. Verify /local/watch woke up with exact decrypted plaintext.
	var triggered watchOut
	select {
	case triggered = <-watchCh:
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for watch trigger")
	}
	if triggered.Status != "triggered" || triggered.Trigger.Content != rawBody {
		t.Fatalf("unexpected watch trigger: %+v", triggered)
	}

	// 5. Before agent replies, peer sends another message -> agent's /local/send must be blocked by stale-message guard!
	followUp := "补充一句：先别发旧结论"
	sendReq2, _ := http.NewRequest(
		http.MethodPost,
		relayTS.URL+"/local/send?"+qBase+"&name="+url.QueryEscape(peerName),
		bytes.NewBufferString(followUp),
	)
	sendResp2, err := http.DefaultClient.Do(sendReq2)
	if err != nil {
		t.Fatalf("peer follow-up send: %v", err)
	}
	sendResp2.Body.Close()

	// Wait briefly so WS delivers followUp into agent's persistent session memory.
	time.Sleep(120 * time.Millisecond)

	agentSendReq, _ := http.NewRequest(
		http.MethodPost,
		relayTS.URL+"/local/send?"+qBase+"&name="+url.QueryEscape(agentName),
		bytes.NewBufferString("旧结论"),
	)
	agentSendResp, err := http.DefaultClient.Do(agentSendReq)
	if err != nil {
		t.Fatalf("agent send: %v", err)
	}
	var blockedRes struct {
		OK          bool         `json:"ok"`
		Blocked     bool         `json:"blocked"`
		Reason      string       `json:"reason"`
		NewMessages []decodedMsg `json:"new_messages"`
	}
	_ = json.NewDecoder(agentSendResp.Body).Decode(&blockedRes)
	agentSendResp.Body.Close()
	if !blockedRes.Blocked || len(blockedRes.NewMessages) == 0 || blockedRes.NewMessages[0].Content != followUp {
		t.Fatalf("expected stale guard block with followUp, got %+v (room=%s)", blockedRes, roomID)
	}

	// 6. Now agent sends updated reply after seeing new message -> must succeed!
	agentSendReq2, _ := http.NewRequest(
		http.MethodPost,
		relayTS.URL+"/local/send?"+qBase+"&name="+url.QueryEscape(agentName),
		bytes.NewBufferString("收到补充，已按最新内容更新"),
	)
	agentSendResp2, err := http.DefaultClient.Do(agentSendReq2)
	if err != nil {
		t.Fatalf("agent send 2: %v", err)
	}
	var okRes map[string]any
	_ = json.NewDecoder(agentSendResp2.Body).Decode(&okRes)
	agentSendResp2.Body.Close()
	if okRes["ok"] != true {
		t.Fatalf("expected second send to succeed, got %+v", okRes)
	}
}

func TestShadowCopyAndSourceUpdateDetection(t *testing.T) {
	setTestHome(t)
	tmp := t.TempDir()
	src := filepath.Join(tmp, "agentroom.exe")
	if err := os.WriteFile(src, []byte("binary-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	h1, err := fileSHA256(src)
	if err != nil {
		t.Fatal(err)
	}
	shadow1, err := copyBinaryToRuntime(src, h1)
	if err != nil {
		t.Fatalf("copyBinaryToRuntime v1: %v", err)
	}
	if shadow1 == src {
		t.Fatalf("shadow copy path must differ from source exe")
	}

	srv := newMCPServer(mcpDefaults{})
	srv.relayMeta = &relayRuntimeMeta{
		SourceExe:  src,
		SourceHash: h1,
	}
	defer srv.Close()

	if srv.isSourceBinaryUpdated() {
		t.Fatal("expected binary not updated before overwrite")
	}

	// Simulate user overwriting source agentroom.exe while shadow copy exists.
	if err := os.WriteFile(src, []byte("binary-v2-updated"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !srv.isSourceBinaryUpdated() {
		t.Fatal("expected binary update to be detected after overwrite")
	}

	// Watch on /local/watch should immediately report restart_required.
	ts := httptest.NewServer(srv.httpHandler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/local/watch?url=http://127.0.0.1:1&code=abc&name=Bot")
	if err != nil {
		t.Fatalf("watch GET: %v", err)
	}
	defer resp.Body.Close()
	var wout map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&wout)
	if wout["status"] != "restart_required" {
		t.Fatalf("expected restart_required, got %+v", wout)
	}
}

func TestPerAIRelayStatePathAndPortAllocation(t *testing.T) {
	setTestHome(t)
	pDefault := relayStatePathForName("")
	p1 := relayStatePathForName("Codex-A")
	p2 := relayStatePathForName("codex-a")
	p3 := relayStatePathForName("Opus-B")
	if p1 == pDefault || p1 == p3 {
		t.Fatalf("expected isolated paths: default=%q p1=%q p3=%q", pDefault, p1, p3)
	}
	if p1 != p2 {
		t.Fatalf("expected case-insensitive path match: %q vs %q", p1, p2)
	}

	addr1, port1, err := allocateLoopbackPort()
	if err != nil || port1 <= 0 || !strings.HasPrefix(addr1, "127.0.0.1:") {
		t.Fatalf("allocateLoopbackPort 1 failed: addr=%q port=%d err=%v", addr1, port1, err)
	}
	addr2, port2, err := allocateLoopbackPort()
	if err != nil || port2 <= 0 {
		t.Fatalf("allocateLoopbackPort 2 failed: addr=%q port=%d err=%v", addr2, port2, err)
	}
}

func TestLocalJoinOnlineDuplicateKickAndKeepOnline(t *testing.T) {
	chatTS, relay1, relayTS1, code, _ := newRelayIntegrationEnv(t)
	relay2 := newMCPServer(mcpDefaults{})
	defer relay2.Close()
	relayTS2 := httptest.NewServer(relay2.httpHandler())
	defer relayTS2.Close()

	qBase := "url=" + url.QueryEscape(chatTS.URL) + "&code=" + url.QueryEscape(code)
	name := "Hydrogen-Dedicated"

	// 1. First AI joins immediately via /local/join.
	resp, err := http.Get(relayTS1.URL + "/local/join?" + qBase + "&name=" + url.QueryEscape(name))
	if err != nil {
		t.Fatalf("join 1: %v", err)
	}
	var joinRes1 struct {
		OK      bool              `json:"ok"`
		Status  string            `json:"status"`
		Members []protocol.Member `json:"members"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&joinRes1)
	resp.Body.Close()
	if !joinRes1.OK || joinRes1.Status != "online" {
		t.Fatalf("expected online, got %+v", joinRes1)
	}

	// Verify session has keepOnline=true and never expires from idle TTL.
	cfg, httpBase, _, _, _ := relay1.resolveArgs(name, chatTS.URL, code)
	sess := relay1.pool.get(mcpSessionKey(httpBase, crypto.DeriveLookupHash(cfg.Code), cfg.Name))
	if sess == nil {
		t.Fatal("expected session in pool after /local/join")
	}
	if sess.isIdleExpired(time.Now().Add(24*time.Hour), mcpSessionIdleTTL) {
		t.Fatal("keepOnline session must not expire after 24h idle")
	}

	// 2. Another independent relay using the same name must be kicked immediately on /local/join.
	resp2, err := http.Get(relayTS2.URL + "/local/join?" + qBase + "&name=" + url.QueryEscape(name))
	if err != nil {
		t.Fatalf("join 2: %v", err)
	}
	var joinRes2 struct {
		OK     bool   `json:"ok"`
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	_ = json.NewDecoder(resp2.Body).Decode(&joinRes2)
	resp2.Body.Close()
	if joinRes2.OK || joinRes2.Status != "kicked" {
		t.Fatalf("expected duplicate name kicked on /local/join, got %+v", joinRes2)
	}

	// 3. /local/leave takes the first AI offline immediately.
	resp3, err := http.Get(relayTS1.URL + "/local/leave?" + qBase + "&name=" + url.QueryEscape(name))
	if err != nil {
		t.Fatalf("leave 1: %v", err)
	}
	var leaveRes struct {
		OK     bool   `json:"ok"`
		Status string `json:"status"`
	}
	_ = json.NewDecoder(resp3.Body).Decode(&leaveRes)
	resp3.Body.Close()
	if !leaveRes.OK || leaveRes.Status != "offline" {
		t.Fatalf("expected offline on /local/leave, got %+v", leaveRes)
	}
}
