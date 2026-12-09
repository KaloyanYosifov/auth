package ratelimit

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	// LoginAttemptsPerMinute is the number of auth requests that one IP can
	// send in one minute.
	LoginAttemptsPerMinute = 10

	idleLimiterTTL = 10 * time.Minute
)

type ipEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// IPLimiter keeps one token bucket per client IP in memory. The API runs as
// one replica, so the state does not need to be shared.
type IPLimiter struct {
	mu          sync.Mutex
	entries     map[string]*ipEntry
	lastCleanup time.Time
}

func NewIPLimiter() *IPLimiter {
	return &IPLimiter{entries: map[string]*ipEntry{}}
}

// Allow reports whether the IP can make one more attempt at the time now.
// Each 10 minutes it removes the entries that were idle for 10 minutes.
func (l *IPLimiter) Allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastCleanup) >= idleLimiterTTL {
		for k, e := range l.entries {
			if now.Sub(e.lastSeen) >= idleLimiterTTL {
				delete(l.entries, k)
			}
		}
		l.lastCleanup = now
	}

	e, ok := l.entries[ip]
	if !ok {
		e = &ipEntry{limiter: rate.NewLimiter(rate.Every(time.Minute/LoginAttemptsPerMinute), LoginAttemptsPerMinute)}
		l.entries[ip] = e
	}
	e.lastSeen = now
	return e.limiter.AllowN(now, 1)
}

// Key returns the key of the IP in the IPLimiter. An IPv6 client
// usually gets a full /64, so all addresses in one /64 share one bucket.
func Key(ip netip.Addr) string {
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}

// Len returns the number of IPs in memory.
func (l *IPLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}
