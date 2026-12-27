package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMCPInitializeAndToolsList(t *testing.T) {
	srv := newMCPServer(mcpDefaults{})
	defer srv.Close()

	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	resp, ok := srv.handleRPC([]byte(initReq))
	if !ok || resp.Error != nil {
		t.Fatalf("initialize failed: ok=%v resp=%+v", ok, resp)
	}

	// Notification should return ok=false (no response frame).
	if _, ok := srv.handleRPC([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); ok {
		t.Fatal("expected no response for notification")
	}

	listReq := `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	resp, ok = srv.handleRPC([]byte(listReq))
	if !ok || resp.Error != nil {
		t.Fatalf("tools/list failed: ok=%v resp=%+v", ok, resp)
	}
	resMap, _ := resp.Result.(map[string]any)
	tools, _ := resMap["tools"].([]mcpToolDef)
	if len(tools) != 4 {
		t.Fatalf("expected 4 tools, got %d", len(tools))
	}
}

func TestMCPHTTPAndCORS(t *testing.T) {
	srv := newMCPServer(mcpDefaults{})
	defer srv.Close()

	// OPTIONS preflight
	req := httptest.NewRequest(http.MethodOptions, "/mcp", nil)
	w := httptest.NewRecorder()
	srv.handleHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS status = %d, want 204", w.Code)
	}
	if w.Header().Get("Access-Control-Allow-Origin") == "" {
		t.Fatal("expected CORS header on OPTIONS")
	}

	// POST tools/call missing content -> isError=true
	body := []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"agentroom_send","arguments":{}}}`)
	req = httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	w = httptest.NewRecorder()
	srv.handleHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST status = %d, want 200", w.Code)
	}
	var rpc jsonRPCResponse
	if err := json.Unmarshal(w.Body.Bytes(), &rpc); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if rpc.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", rpc.Error)
	}
	resultMap, _ := rpc.Result.(map[string]any)
	if resultMap["isError"] != true {
		t.Fatalf("expected isError=true for missing content, got %+v", resultMap)
	}
}

func TestMCPSessionKeyIsolation(t *testing.T) {
	k1 := mcpSessionKey("room-a:19527/", "hash1", "Gemini-Web-小甲")
	k2 := mcpSessionKey("ROOM-A:19527", "hash1", "gemini-web-小甲")
	k3 := mcpSessionKey("room-a:19527", "hash1", "Gemini-Web-小乙")
	if k1 != k2 {
		t.Fatalf("expected normalized keys equal: %q vs %q", k1, k2)
	}
	if k1 == k3 {
		t.Fatalf("expected distinct keys for different names: %q vs %q", k1, k3)
	}
}

func TestMCPSSETransport(t *testing.T) {
	srv := newMCPServer(mcpDefaults{})
	defer srv.Close()

	ts := httptest.NewServer(srv.httpHandler())
	defer ts.Close()

	// Unknown session returns 404.
	resp, err := http.Post(ts.URL+"/messages?sessionId=missing", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST missing session: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing session status = %d, want 404", resp.StatusCode)
	}

	// Open SSE stream.
	sseResp, err := http.Get(ts.URL + "/sse")
	if err != nil {
		t.Fatalf("GET /sse: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /sse status = %d, want 200", sseResp.StatusCode)
	}
	if ct := sseResp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}

	reader := bufio.NewReader(sseResp.Body)
	eventLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read endpoint event: %v", err)
	}
	dataLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read endpoint data: %v", err)
	}
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read endpoint blank line: %v", err)
	}
	if strings.TrimSpace(eventLine) != "event: endpoint" {
		t.Fatalf("expected event: endpoint, got %q", eventLine)
	}
	endpoint := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(dataLine), "data:"))
	if !strings.HasPrefix(endpoint, "/messages?sessionId=") {
		t.Fatalf("unexpected endpoint data: %q", endpoint)
	}

	// Send initialize with legacy SSE protocol version.
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`
	postResp, err := http.Post(ts.URL+endpoint, "application/json", strings.NewReader(initBody))
	if err != nil {
		t.Fatalf("POST %s: %v", endpoint, err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST status = %d, want 202", postResp.StatusCode)
	}

	// Read SSE message response with timeout.
	msgCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		ev, err := reader.ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		if strings.TrimSpace(ev) != "event: message" {
			msgCh <- "unexpected event: " + ev
			return
		}
		d, err := reader.ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		msgCh <- strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "data:"))
	}()

	select {
	case err := <-errCh:
		t.Fatalf("read SSE message: %v", err)
	case payload := <-msgCh:
		var rpc jsonRPCResponse
		if err := json.Unmarshal([]byte(payload), &rpc); err != nil {
			t.Fatalf("unmarshal SSE payload %q: %v", payload, err)
		}
		if rpc.Error != nil {
			t.Fatalf("unexpected RPC error: %+v", rpc.Error)
		}
		resMap, _ := rpc.Result.(map[string]any)
		if resMap["protocolVersion"] != "2024-11-05" {
			t.Fatalf("expected protocolVersion 2024-11-05, got %v", resMap["protocolVersion"])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SSE initialize response")
	}
}
