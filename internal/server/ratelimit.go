package server

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	MaxFailedAttempts = 5
	RateLimitWindow   = 24 * time.Hour
)

type BlockedEntry struct {
	Key       string    `json:"key"`
	Attempts  int       `json:"attempts"`
	ExpiresAt time.Time `json:"expires_at"`
}

type RateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	nowFunc  func() time.Time
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		attempts: make(map[string][]time.Time),
		nowFunc:  time.Now,
	}
}

// ClientRateKey normalizes IPv4 to the exact IP and IPv6 to its /64 prefix.
func ClientRateKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix := netip.PrefixFrom(addr, 64).Masked()
	return prefix.String()
}

func (rl *RateLimiter) IsBlocked(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.nowFunc()
	kept := rl.prune(key, now)
	return len(kept) >= MaxFailedAttempts
}

func (rl *RateLimiter) RecordFailure(key string) int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.nowFunc()
	kept := rl.prune(key, now)
	kept = append(kept, now)
	rl.attempts[key] = kept
	return len(kept)
}

func (rl *RateLimiter) Reset(key string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.attempts, key)
}

func (rl *RateLimiter) ListBlocked() []BlockedEntry {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.nowFunc()
	out := make([]BlockedEntry, 0)
	for key := range rl.attempts {
		kept := rl.prune(key, now)
		if len(kept) >= MaxFailedAttempts {
			out = append(out, BlockedEntry{
				Key:       key,
				Attempts:  len(kept),
				ExpiresAt: kept[0].Add(RateLimitWindow),
			})
		}
	}
	return out
}

func (rl *RateLimiter) prune(key string, now time.Time) []time.Time {
	cutoff := now.Add(-RateLimitWindow)
	list := rl.attempts[key]
	kept := list[:0]
	for _, t := range list {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(rl.attempts, key)
		return nil
	}
	rl.attempts[key] = kept
	return kept
}
