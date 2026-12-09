package ratelimit_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/KaloyanYosifov/auth/ratelimit"
)

func TestIPLimiter(t *testing.T) {
	now := time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
	l := ratelimit.NewIPLimiter()

	for i := range 10 {
		if !l.Allow("192.0.2.1", now) {
			t.Fatalf("attempt %d was refused", i+1)
		}
	}
	if l.Allow("192.0.2.1", now) {
		t.Fatal("attempt 11 was allowed")
	}
	if !l.Allow("192.0.2.2", now) {
		t.Fatal("another IP was refused")
	}

	later := now.Add(time.Minute)
	for i := range 10 {
		if !l.Allow("192.0.2.1", later) {
			t.Fatalf("attempt %d after a minute was refused", i+1)
		}
	}
	if l.Allow("192.0.2.1", later) {
		t.Fatal("attempt 11 after a minute was allowed")
	}
}

func TestIPLimiterRemovesIdleEntries(t *testing.T) {
	now := time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
	l := ratelimit.NewIPLimiter()
	l.Allow("192.0.2.1", now)
	l.Allow("192.0.2.2", now.Add(11*time.Minute))
	if n := l.Len(); n != 1 {
		t.Fatalf("Len = %d, want 1", n)
	}
}

func TestLimiterKey(t *testing.T) {
	for _, tc := range []struct{ ip, want string }{
		{"192.0.2.1", "192.0.2.1"},
		{"2001:db8:0:1::1", "2001:db8:0:1::/64"},
		{"2001:db8:0:1:ffff:ffff:ffff:ffff", "2001:db8:0:1::/64"},
		{"2001:db8:0:2::1", "2001:db8:0:2::/64"},
	} {
		if got := ratelimit.Key(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("Key(%s) = %q, want %q", tc.ip, got, tc.want)
		}
	}
}
