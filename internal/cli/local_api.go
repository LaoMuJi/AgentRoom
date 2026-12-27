package cli

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"agentroom/internal/protocol"
)

type localCommonReq struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	Code       string `json:"code"`
	TimeoutSec int    `json:"timeout_sec"`
	Buffer     int    `json:"buffer"`
	Content    string `json:"content"`
	ReplyTo    int64  `json:"reply_to"`
	Force      bool   `json:"force"`
}

func (s *mcpServer) registerLocalRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/local/whoami", s.withLocalGuard(s.handleLocalWhoami))
	mux.HandleFunc("/local/members", s.withLocalGuard(s.handleLocalMembers))
	mux.HandleFunc("/local/join", s.withLocalGuard(s.handleLocalJoin))
	mux.HandleFunc("/local/leave", s.withLocalGuard(s.handleLocalLeave))
	mux.HandleFunc("/local/watch", s.withLocalGuard(s.handleLocalWatch))
	mux.HandleFunc("/local/send", s.withLocalGuard(s.handleLocalSend))
	mux.HandleFunc("/local/shutdown", s.withLocalGuard(s.handleLocalShutdown))
}

// withLocalGuard blocks cross-origin browser requests (CSRF) while allowing
// local CLI/HTTP callers (curl, PowerShell, Python, etc.) with no Origin header.
func (s *mcpServer) withLocalGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(r.Header.Get("Origin")) != "" ||
			strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")) != "" {
			writeLocalJSON(w, http.StatusForbidden, map[string]any{
				"ok":    false,
				"error": "browser cross-origin requests are forbidden on /local/*",
			})
			return
		}
		next(w, r)
	}
}

func writeLocalJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func parseBoolParam(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseLocalCommon(r *http.Request, rawBody []byte) (localCommonReq, error) {
	var out localCommonReq
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.Contains(ct, "application/json") && len(strings.TrimSpace(string(rawBody))) > 0 {
		if err := json.Unmarshal(rawBody, &out); err != nil {
			return out, err
		}
	}

	q := r.URL.Query()
	if out.Name == "" {
		if v := strings.TrimSpace(q.Get("name")); v != "" {
			out.Name = v
		} else if v := strings.TrimSpace(r.Header.Get("X-AgentRoom-Name")); v != "" {
			out.Name = v
		}
	}
	if out.URL == "" {
		if v := strings.TrimSpace(q.Get("url")); v != "" {
			out.URL = v
		} else if v := strings.TrimSpace(r.Header.Get("X-AgentRoom-Url")); v != "" {
			out.URL = v
		}
	}
	if out.Code == "" {
		if v := strings.TrimSpace(q.Get("code")); v != "" {
			out.Code = v
		} else if v := strings.TrimSpace(r.Header.Get("X-AgentRoom-Code")); v != "" {
			out.Code = v
		}
	}
	if out.TimeoutSec == 0 {
		if v := strings.TrimSpace(q.Get("timeout_sec")); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				out.TimeoutSec = n
			}
		}
	}
	if out.Buffer == 0 {
		if v := strings.TrimSpace(q.Get("buffer")); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				out.Buffer = n
			}
		}
	}
	if out.ReplyTo == 0 {
		if v := strings.TrimSpace(q.Get("reply_to")); v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				out.ReplyTo = n
			}
		} else if v := strings.TrimSpace(r.Header.Get("X-AgentRoom-Reply")); v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				out.ReplyTo = n
			}
		}
	}
	if !out.Force {
		if parseBoolParam(q.Get("force")) || parseBoolParam(r.Header.Get("X-AgentRoom-Force")) {
			out.Force = true
		}
	}
	if out.Content == "" {
		if !strings.Contains(ct, "application/json") && len(rawBody) > 0 {
			out.Content = string(rawBody)
		} else if v := q.Get("content"); v != "" {
			out.Content = v
		}
	}
	return out, nil
}

func readLimitedBody(r *http.Request, maxBytes int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	return io.ReadAll(io.LimitReader(r.Body, maxBytes))
}

func readAndParseLocal(w http.ResponseWriter, r *http.Request, allowGET bool, maxBytes int64) (localCommonReq, bool) {
	if allowGET {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeLocalJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
			return localCommonReq{}, false
		}
	} else if r.Method != http.MethodPost {
		writeLocalJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return localCommonReq{}, false
	}
	raw, err := readLimitedBody(r, maxBytes)
	if err != nil {
		writeLocalJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return localCommonReq{}, false
	}
	req, err := parseLocalCommon(r, raw)
	if err != nil {
		writeLocalJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json: " + err.Error()})
		return localCommonReq{}, false
	}
	return req, true
}

func (s *mcpServer) handleLocalWhoami(w http.ResponseWriter, r *http.Request) {
	req, ok := readAndParseLocal(w, r, true, 64*1024)
	if !ok {
		return
	}
	res := s.doWhoami(req.Name)
	res["ok"] = true
	writeLocalJSON(w, http.StatusOK, res)
}

func (s *mcpServer) handleLocalMembers(w http.ResponseWriter, r *http.Request) {
	req, ok := readAndParseLocal(w, r, true, 64*1024)
	if !ok {
		return
	}
	res, err := s.doMembers(req.Name, req.URL, req.Code)
	if err != nil {
		writeLocalJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	res["ok"] = true
	writeLocalJSON(w, http.StatusOK, res)
}

func (s *mcpServer) handleLocalJoin(w http.ResponseWriter, r *http.Request) {
	req, ok := readAndParseLocal(w, r, true, 64*1024)
	if !ok {
		return
	}
	if s.isSourceBinaryUpdated() {
		writeLocalJSON(w, http.StatusOK, map[string]any{
			"ok":     false,
			"status": "restart_required",
			"reason": "binary_updated",
		})
		if s.relayMeta != nil && s.relayMeta.OnShutdown != nil {
			go func() {
				time.Sleep(50 * time.Millisecond)
				s.pool.closeAllWithReason("restart_required")
				s.relayMeta.OnShutdown()
			}()
		}
		return
	}
	res, err := s.doJoin(req.Name, req.URL, req.Code, req.Buffer)
	if err != nil {
		writeLocalJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeLocalJSON(w, http.StatusOK, res)
}

func (s *mcpServer) handleLocalLeave(w http.ResponseWriter, r *http.Request) {
	req, ok := readAndParseLocal(w, r, true, 64*1024)
	if !ok {
		return
	}
	res, err := s.doLeave(req.Name, req.URL, req.Code)
	if err != nil {
		writeLocalJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeLocalJSON(w, http.StatusOK, res)
}

func (s *mcpServer) handleLocalWatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeLocalJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if s.isSourceBinaryUpdated() {
		writeLocalJSON(w, http.StatusOK, map[string]any{
			"status":    "restart_required",
			"reason":    "binary_updated",
			"triggered": false,
		})
		if s.relayMeta != nil && s.relayMeta.OnShutdown != nil {
			go func() {
				time.Sleep(50 * time.Millisecond)
				s.pool.closeAllWithReason("restart_required")
				s.relayMeta.OnShutdown()
			}()
		}
		return
	}
	req, ok := readAndParseLocal(w, r, true, 64*1024)
	if !ok {
		return
	}
	res, err := s.doWatch(req.Name, req.URL, req.Code, req.TimeoutSec, req.Buffer)
	if err != nil {
		writeLocalJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeLocalJSON(w, http.StatusOK, res)
}

func (s *mcpServer) handleLocalSend(w http.ResponseWriter, r *http.Request) {
	req, ok := readAndParseLocal(w, r, false, int64(protocol.MaxMessageBytes*2+4096))
	if !ok {
		return
	}
	res, err := s.doSend(req.Name, req.URL, req.Code, req.Content, req.ReplyTo, req.Force)
	if err != nil {
		writeLocalJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeLocalJSON(w, http.StatusOK, res)
}

func (s *mcpServer) handleLocalShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeLocalJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if s.relayMeta != nil && s.relayMeta.RelayToken != "" {
		got := strings.TrimSpace(r.Header.Get("X-Relay-Token"))
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.relayMeta.RelayToken)) != 1 {
			writeLocalJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "invalid relay token"})
			return
		}
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "shutting_down"})
	if s.relayMeta != nil && s.relayMeta.OnShutdown != nil {
		go func() {
			time.Sleep(30 * time.Millisecond)
			s.relayMeta.OnShutdown()
		}()
	}
}
