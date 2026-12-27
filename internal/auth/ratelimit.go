package auth

import (
	"net/netip"
	"sync"
	"time"
)

// Limiter is a keyed token bucket (e.g. per client network). Memory is
// bounded: when the table is full the stalest keys make room, so a flood of
// addresses can never lock out everybody else.
type Limiter struct {
	mu      sync.Mutex
	every   time.Duration // one token per interval
	burst   float64
	max     int
	entries map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	seen   time.Time
}

func NewLimiter(every time.Duration, burst int) *Limiter {
	return &Limiter{every: every, burst: float64(burst), max: 50_000, entries: map[string]*bucket{}, now: time.Now}
}

func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.entries[key]
	if !ok {
		if len(l.entries) >= l.max {
			l.evict(now)
		}
		b = &bucket{tokens: l.burst, seen: now}
		l.entries[key] = b
	}
	b.tokens = min(l.burst, b.tokens+float64(now.Sub(b.seen))/float64(l.every))
	b.seen = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// evict drops refilled buckets (they carry no information) and, if that is
// not enough, the stalest of a random sample of ten until 10 % are free.
func (l *Limiter) evict(now time.Time) {
	full := time.Duration(float64(l.every) * l.burst)
	for k, b := range l.entries {
		if now.Sub(b.seen) >= full {
			delete(l.entries, k)
		}
	}
	for len(l.entries) > l.max*9/10 {
		var oldest string
		var seen time.Time
		n := 0
		for k, b := range l.entries {
			if oldest == "" || b.seen.Before(seen) {
				oldest, seen = k, b.seen
			}
			if n++; n == 10 {
				break
			}
		}
		delete(l.entries, oldest)
	}
}

// NetKey groups IPv6 clients by /64, because one host owns a whole /64.
func NetKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	p, _ := a.WithZone("").Prefix(64)
	return p.String()
}
