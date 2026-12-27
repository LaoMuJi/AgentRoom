package server

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ipv6Candidate struct {
	IPAddress       string
	SuffixOrigin    string
	PrefixOrigin    string
	InterfaceMetric int
}

type rawNetIPAddr struct {
	IPAddress       string `json:"IPAddress"`
	SuffixOrigin    any    `json:"SuffixOrigin"`
	PrefixOrigin    any    `json:"PrefixOrigin"`
	InterfaceMetric any    `json:"InterfaceMetric"`
}

var (
	ipv6CacheMu   sync.Mutex
	ipv6CacheVal  string
	ipv6CacheTime time.Time
)

const ipv6CacheTTL = 30 * time.Second

// DetectPermanentPublicIPv6 returns a bracketed permanent global unicast IPv6
// address (e.g. "[240e:...]") when available, cached briefly to avoid spawning
// OS queries on every HTTP request.
func DetectPermanentPublicIPv6() string {
	ipv6CacheMu.Lock()
	if time.Since(ipv6CacheTime) < ipv6CacheTTL && ipv6CacheTime != (time.Time{}) {
		v := ipv6CacheVal
		ipv6CacheMu.Unlock()
		return v
	}
	ipv6CacheMu.Unlock()

	detected := detectPermanentPublicIPv6Uncached()

	ipv6CacheMu.Lock()
	ipv6CacheVal = detected
	ipv6CacheTime = time.Now()
	ipv6CacheMu.Unlock()
	return detected
}

func detectPermanentPublicIPv6Uncached() string {
	if runtime.GOOS == "windows" {
		if addr := detectWindowsPermanentIPv6(); addr != "" {
			return addr
		}
	}
	return detectFallbackGlobalIPv6()
}

func detectWindowsPermanentIPv6() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	psCmd := `Get-NetIPAddress -AddressFamily IPv6 -AddressState Preferred -ErrorAction SilentlyContinue | ` +
		`Where-Object { $_.IPAddress -notlike 'fe80*' -and $_.IPAddress -notlike 'fc*' -and $_.IPAddress -notlike 'fd*' -and $_.IPAddress -ne '::1' } | ` +
		`Select-Object IPAddress,SuffixOrigin,PrefixOrigin,InterfaceMetric | ConvertTo-Json -Compress`
	out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psCmd).Output()
	if err != nil {
		return ""
	}
	candidates := parseWindowsIPv6JSON(out)
	return selectPreferredIPv6(candidates)
}

func parseWindowsIPv6JSON(data []byte) []ipv6Candidate {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var rawList []rawNetIPAddr
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &rawList); err != nil {
			return nil
		}
	} else {
		var single rawNetIPAddr
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return nil
		}
		rawList = []rawNetIPAddr{single}
	}
	out := make([]ipv6Candidate, 0, len(rawList))
	for _, r := range rawList {
		out = append(out, ipv6Candidate{
			IPAddress:       strings.TrimSpace(r.IPAddress),
			SuffixOrigin:    stringifyAny(r.SuffixOrigin),
			PrefixOrigin:    stringifyAny(r.PrefixOrigin),
			InterfaceMetric: intAny(r.InterfaceMetric, 9999),
		})
	}
	return out
}

func isTemporarySuffix(origin string) bool {
	s := strings.ToLower(strings.TrimSpace(origin))
	// Windows MSFT_NetIPAddress SuffixOrigin enum: 4 = Random (temporary privacy address).
	return s == "random" || s == "4"
}

func isPublicGlobalIPv6(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return netip.Addr{}, false
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsPrivate() || !addr.IsGlobalUnicast() {
		return netip.Addr{}, false
	}
	return addr, true
}

func selectPreferredIPv6(candidates []ipv6Candidate) string {
	type scored struct {
		addr   netip.Addr
		metric int
	}
	var valid []scored
	for _, c := range candidates {
		if isTemporarySuffix(c.SuffixOrigin) {
			continue
		}
		addr, ok := isPublicGlobalIPv6(c.IPAddress)
		if !ok {
			continue
		}
		valid = append(valid, scored{addr: addr, metric: c.InterfaceMetric})
	}
	if len(valid) == 0 {
		return ""
	}
	sort.SliceStable(valid, func(i, j int) bool {
		return valid[i].metric < valid[j].metric
	})
	return "[" + valid[0].addr.String() + "]"
}

func detectFallbackGlobalIPv6() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		if addr, ok := isPublicGlobalIPv6(ipNet.IP.String()); ok {
			return "[" + addr.String() + "]"
		}
	}
	return ""
}

func stringifyAny(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.Itoa(int(x))
	case int:
		return strconv.Itoa(x)
	default:
		return ""
	}
}

func intAny(v any, fallback int) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	}
	return fallback
}
