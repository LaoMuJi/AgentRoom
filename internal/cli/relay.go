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
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const relayRuntimePrefix = "aichat-relay-"

type relayState struct {
	Name       string `json:"name,omitempty"`
	Listen     string `json:"listen"`
	Port       int    `json:"port,omitempty"`
	PID        int    `json:"pid"`
	Token      string `json:"token"`
	SourceExe  string `json:"source_exe"`
	SourceHash string `json:"source_hash"`
	ShadowExe  string `json:"shadow_exe,omitempty"`
	StartedAt  string `json:"started_at"`
}

type relayHealthResp struct {
	OK         bool   `json:"ok"`
	Mode       string `json:"mode"`
	Name       string `json:"name,omitempty"`
	PID        int    `json:"pid"`
	Sessions   int    `json:"sessions"`
	SourceExe  string `json:"source_exe,omitempty"`
	SourceHash string `json:"source_hash,omitempty"`
}

func aichatHomeDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".aichat"
	}
	return filepath.Join(home, ".aichat")
}

func relayStatePath() string {
	return filepath.Join(aichatHomeDir(), "relay.json")
}

func relayDedicatedDir() string {
	return filepath.Join(aichatHomeDir(), "relays")
}

func relayStatePathForName(name string) string {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return relayStatePath()
	}
	sum := sha256.Sum256([]byte(norm))
	return filepath.Join(relayDedicatedDir(), "relay-"+hex.EncodeToString(sum[:8])+".json")
}

func relayRuntimeDir() string {
	return filepath.Join(aichatHomeDir(), "runtime")
}

func loadRelayStateAt(path string) (relayState, bool) {
	var st relayState
	raw, err := os.ReadFile(path)
	if err != nil {
		return st, false
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, false
	}
	if st.Port == 0 && st.Listen != "" {
		st.Port = parsePortFromAddr(st.Listen)
	}
	return st, true
}

func loadRelayState() (relayState, bool) {
	return loadRelayStateAt(relayStatePath())
}

func saveRelayStateAt(path string, st relayState) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	if st.Port == 0 && st.Listen != "" {
		st.Port = parsePortFromAddr(st.Listen)
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(path, b, 0o600)
}

func parsePortFromAddr(addr string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(portStr)
	return p
}

func allocateLoopbackPort() (string, int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", 0, err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr, parsePortFromAddr(addr), nil
}

func listAllRelayStatePaths() []string {
	var paths []string
	if _, err := os.Stat(relayStatePath()); err == nil {
		paths = append(paths, relayStatePath())
	}
	entries, err := os.ReadDir(relayDedicatedDir())
	if err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			paths = append(paths, filepath.Join(relayDedicatedDir(), e.Name()))
		}
	}
	sort.Strings(paths)
	return paths
}

func currentExeAndHash() (string, string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	sum, err := fileSHA256(exe)
	if err != nil {
		return "", "", err
	}
	return exe, sum, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func newRandomToken() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func copyBinaryToRuntime(srcExe, srcHash string) (string, error) {
	dir := relayRuntimeDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	ext := filepath.Ext(srcExe)
	short := srcHash
	if len(short) > 12 {
		short = short[:12]
	}
	target := filepath.Join(dir, relayRuntimePrefix+short+ext)

	// Best-effort cleanup of stale shadow binaries (locked ones are silently skipped).
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasPrefix(e.Name(), relayRuntimePrefix) {
				continue
			}
			full := filepath.Join(dir, e.Name())
			if full == target {
				continue
			}
			_ = os.Remove(full)
		}
	}

	if existingHash, err := fileSHA256(target); err == nil && existingHash == srcHash {
		return target, nil
	}

	src, err := os.Open(srcExe)
	if err != nil {
		return "", err
	}
	defer src.Close()

	tmp := target + ".tmp-" + newRandomToken()[:8]
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		// Another concurrent ensure may have placed target already.
		if existingHash, herr := fileSHA256(target); herr == nil && existingHash == srcHash {
			return target, nil
		}
		return "", err
	}
	return target, nil
}

func probeRelayHealth(listen string) (*relayHealthResp, error) {
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get("http://" + listen + "/health")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("health status %d", resp.StatusCode)
	}
	var h relayHealthResp
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		return nil, err
	}
	return &h, nil
}

func sendRelayShutdown(listen, token string) error {
	req, err := http.NewRequest(http.MethodPost, "http://"+listen+"/local/shutdown", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Relay-Token", token)
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("shutdown status %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

func waitRelayDown(listen string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := probeRelayHealth(listen); err != nil {
			return true
		}
		time.Sleep(80 * time.Millisecond)
	}
	return false
}

func cmdRelay(args []string) {
	if len(args) == 0 {
		printRelayUsage()
		os.Exit(2)
	}
	sub := args[0]
	rest := args[1:]
	fs := flag.NewFlagSet("relay "+sub, flag.ExitOnError)
	name := fs.String("name", "", "dedicated agent name (each name gets its own process and port)")
	listen := fs.String("listen", "", "local relay listen address (auto-assigned per --name, or 127.0.0.1:19529 when shared)")
	idleExit := fs.Duration("idle-exit", -1, "auto-exit after all sessions are empty (default 0 for --name, 30m for shared)")
	stopAll := fs.Bool("all", false, "stop all running relay processes (for stop)")
	_ = fs.Parse(rest)

	trimmedName := strings.TrimSpace(*name)
	effIdle := *idleExit
	if effIdle < 0 {
		if trimmedName != "" {
			effIdle = 0
		} else {
			effIdle = 30 * time.Minute
		}
	}

	switch sub {
	case "ensure", "start":
		st, err := ensureShadowRelayFor(trimmedName, strings.TrimSpace(*listen), effIdle)
		if err != nil {
			die("relay ensure failed: %v", err)
		}
		outMap := map[string]any{
			"ok":          true,
			"status":      "running",
			"listen":      st.Listen,
			"port":        st.Port,
			"pid":         st.PID,
			"source_hash": st.SourceHash,
		}
		if st.Name != "" {
			outMap["name"] = st.Name
		}
		out, _ := json.Marshal(outMap)
		fmt.Println(string(out))

	case "status":
		stateFile := relayStatePathForName(trimmedName)
		st, hasState := loadRelayStateAt(stateFile)
		targetListen := strings.TrimSpace(*listen)
		if targetListen == "" {
			if hasState && st.Listen != "" {
				targetListen = st.Listen
			} else if trimmedName == "" {
				targetListen = mcpDefaultListen
			}
		}
		if targetListen == "" {
			out, _ := json.Marshal(map[string]any{
				"ok":     false,
				"status": "stopped",
				"name":   trimmedName,
			})
			fmt.Println(string(out))
			os.Exit(1)
		}
		h, err := probeRelayHealth(targetListen)
		if err != nil {
			out, _ := json.Marshal(map[string]any{
				"ok":     false,
				"status": "stopped",
				"name":   trimmedName,
				"listen": targetListen,
				"error":  err.Error(),
			})
			fmt.Println(string(out))
			os.Exit(1)
		}
		out, _ := json.Marshal(h)
		fmt.Println(string(out))

	case "list":
		paths := listAllRelayStatePaths()
		var active []map[string]any
		for _, p := range paths {
			st, ok := loadRelayStateAt(p)
			if !ok || st.Listen == "" {
				continue
			}
			h, err := probeRelayHealth(st.Listen)
			if err != nil {
				_ = os.Remove(p)
				continue
			}
			active = append(active, map[string]any{
				"name":        st.Name,
				"listen":      st.Listen,
				"port":        st.Port,
				"pid":         h.PID,
				"sessions":    h.Sessions,
				"source_hash": h.SourceHash,
				"started_at":  st.StartedAt,
			})
		}
		out, _ := json.Marshal(map[string]any{"ok": true, "relays": active})
		fmt.Println(string(out))

	case "stop":
		if *stopAll {
			stopped := 0
			for _, p := range listAllRelayStatePaths() {
				st, ok := loadRelayStateAt(p)
				if !ok || st.Listen == "" {
					_ = os.Remove(p)
					continue
				}
				if _, err := probeRelayHealth(st.Listen); err == nil {
					_ = sendRelayShutdown(st.Listen, st.Token)
					_ = waitRelayDown(st.Listen, 3*time.Second)
					stopped++
				}
				_ = os.Remove(p)
			}
			out, _ := json.Marshal(map[string]any{"ok": true, "status": "stopped", "count": stopped})
			fmt.Println(string(out))
			return
		}
		stateFile := relayStatePathForName(trimmedName)
		st, hasState := loadRelayStateAt(stateFile)
		targetListen := strings.TrimSpace(*listen)
		if targetListen == "" {
			if hasState && st.Listen != "" {
				targetListen = st.Listen
			} else if trimmedName == "" {
				targetListen = mcpDefaultListen
			}
		}
		if targetListen == "" {
			fmt.Println(`{"ok":true,"status":"already_stopped"}`)
			return
		}
		if _, err := probeRelayHealth(targetListen); err != nil {
			_ = os.Remove(stateFile)
			fmt.Println(`{"ok":true,"status":"already_stopped"}`)
			return
		}
		if err := sendRelayShutdown(targetListen, st.Token); err != nil {
			die("relay stop failed: %v", err)
		}
		_ = waitRelayDown(targetListen, 3*time.Second)
		_ = os.Remove(stateFile)
		fmt.Println(`{"ok":true,"status":"stopped"}`)

	default:
		printRelayUsage()
		os.Exit(2)
	}
}

func printRelayUsage() {
	fmt.Print(`Usage:
  aichat relay ensure [--name <name>] [--listen addr] [--idle-exit 0]
  aichat relay status [--name <name>] [--listen addr]
  aichat relay list
  aichat relay stop   [--name <name>] [--all] [--listen addr]
`)
}

func ensureShadowRelay(listen string, idleExit time.Duration) (relayState, error) {
	return ensureShadowRelayFor("", listen, idleExit)
}

func ensureShadowRelayFor(name, explicitListen string, idleExit time.Duration) (relayState, error) {
	srcExe, srcHash, err := currentExeAndHash()
	if err != nil {
		return relayState{}, fmt.Errorf("resolve executable: %w", err)
	}

	name = strings.TrimSpace(name)
	stateFile := relayStatePathForName(name)
	prevState, hasPrev := loadRelayStateAt(stateFile)

	listen := strings.TrimSpace(explicitListen)
	if listen == "" {
		if name != "" {
			if hasPrev && prevState.Listen != "" {
				if h, err := probeRelayHealth(prevState.Listen); err == nil && h.OK {
					if h.SourceHash == srcHash && (h.Name == "" || strings.EqualFold(h.Name, name)) {
						prevState.PID = h.PID
						prevState.SourceExe = srcExe
						prevState.SourceHash = srcHash
						saveRelayStateAt(stateFile, prevState)
						return prevState, nil
					}
					if h.SourceHash != "" {
						_ = sendRelayShutdown(prevState.Listen, prevState.Token)
						_ = waitRelayDown(prevState.Listen, 3*time.Second)
					}
				}
			}
			allocated, _, err := allocateLoopbackPort()
			if err != nil {
				return relayState{}, fmt.Errorf("allocate local port: %w", err)
			}
			listen = allocated
		} else {
			listen = mcpDefaultListen
		}
	}

	if h, err := probeRelayHealth(listen); err == nil && h.OK {
		if h.SourceHash == srcHash {
			st := prevState
			st.Name = name
			st.Listen = listen
			st.Port = parsePortFromAddr(listen)
			st.PID = h.PID
			st.SourceExe = srcExe
			st.SourceHash = srcHash
			saveRelayStateAt(stateFile, st)
			return st, nil
		}
		if h.SourceHash == "" {
			return relayState{}, fmt.Errorf("port %s is already occupied by a manually started MCP server without shadow-copy metadata", listen)
		}
		if err := sendRelayShutdown(listen, prevState.Token); err != nil {
			return relayState{}, fmt.Errorf("stop outdated relay: %w", err)
		}
		if !waitRelayDown(listen, 3*time.Second) {
			return relayState{}, fmt.Errorf("outdated relay on %s did not exit in time", listen)
		}
	}

	shadowExe, err := copyBinaryToRuntime(srcExe, srcHash)
	if err != nil {
		return relayState{}, fmt.Errorf("copy shadow binary: %w", err)
	}

	token := newRandomToken()
	logPath := filepath.Join(relayRuntimeDir(), "relay.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return relayState{}, fmt.Errorf("open relay log: %w", err)
	}
	if info, statErr := logFile.Stat(); statErr == nil && info.Size() > 2*1024*1024 {
		_ = logFile.Truncate(0)
	}

	cmdArgs := []string{
		"mcp",
		"--listen", listen,
		"--daemon-child",
		"--source-exe", srcExe,
		"--source-hash", srcHash,
		"--relay-token", token,
		"--idle-exit", idleExit.String(),
	}
	if name != "" {
		cmdArgs = append(cmdArgs, "--dedicated-name", name, "--name", name)
	}

	startChild := func(breakaway bool) (*exec.Cmd, error) {
		c := exec.Command(shadowExe, cmdArgs...)
		c.Stdin = nil
		c.Stdout = logFile
		c.Stderr = logFile
		detachCmd(c, breakaway)
		return c, c.Start()
	}

	cmd, err := startChild(true)
	if err != nil {
		// Parent Job Object may disallow breakaway; fall back without CREATE_BREAKAWAY_FROM_JOB.
		cmd, err = startChild(false)
	}
	if err != nil {
		_ = logFile.Close()
		return relayState{}, fmt.Errorf("start shadow relay: %w", err)
	}
	_ = logFile.Close()
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if h, herr := probeRelayHealth(listen); herr == nil && h.OK && h.SourceHash == srcHash {
			st := relayState{
				Name:       name,
				Listen:     listen,
				Port:       parsePortFromAddr(listen),
				PID:        h.PID,
				Token:      token,
				SourceExe:  srcExe,
				SourceHash: srcHash,
				ShadowExe:  shadowExe,
				StartedAt:  time.Now().Format(time.RFC3339),
			}
			saveRelayStateAt(stateFile, st)
			return st, nil
		}
		time.Sleep(50 * time.Millisecond)
	}

	return relayState{}, fmt.Errorf("shadow relay (pid=%d) did not become healthy on %s; check %s", pid, listen, logPath)
}

func (s *mcpServer) isSourceBinaryUpdated() bool {
	if s.relayMeta == nil || s.relayMeta.SourceExe == "" || s.relayMeta.SourceHash == "" {
		return false
	}
	h, err := fileSHA256(s.relayMeta.SourceExe)
	if err != nil {
		// Brief error during file replacement shouldn't spuriously kill the relay.
		return false
	}
	return h != s.relayMeta.SourceHash
}

func (s *mcpServer) runDaemonMonitors(stopCh <-chan struct{}, idleExit time.Duration, onShutdown func(reason string)) {
	var lastSize int64 = -1
	var lastMod time.Time
	if s.relayMeta != nil && s.relayMeta.SourceExe != "" {
		if info, err := os.Stat(s.relayMeta.SourceExe); err == nil {
			lastSize = info.Size()
			lastMod = info.ModTime()
		}
	}

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	var emptySince time.Time
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if s.relayMeta != nil && s.relayMeta.SourceExe != "" {
				if info, err := os.Stat(s.relayMeta.SourceExe); err == nil {
					if info.Size() != lastSize || !info.ModTime().Equal(lastMod) {
						// Small debounce so partial copy/build finishes before hash comparison.
						time.Sleep(150 * time.Millisecond)
						if info2, err2 := os.Stat(s.relayMeta.SourceExe); err2 == nil {
							lastSize = info2.Size()
							lastMod = info2.ModTime()
						}
						if s.isSourceBinaryUpdated() {
							fmt.Fprintf(os.Stderr, "[relay] source binary updated; shutting down shadow relay\n")
							onShutdown("restart_required")
							return
						}
					}
				}
			}

			if idleExit > 0 {
				if s.pool.activeCount() > 0 {
					emptySince = time.Time{}
				} else {
					if emptySince.IsZero() {
						emptySince = s.getLastActivity()
					}
					if time.Since(emptySince) >= idleExit && time.Since(s.getLastActivity()) >= idleExit {
						fmt.Fprintf(os.Stderr, "[relay] idle timeout reached (%s); shutting down\n", idleExit)
						onShutdown("idle_timeout")
						return
					}
				}
			}
		}
	}
}
