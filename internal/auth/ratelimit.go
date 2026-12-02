package auth

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Limiter is a keyed token-bucket limiter (e.g. per client IP).
type Limiter struct {
	mu      sync.Mutex
	r       rate.Limit
	burst   int
	entries map[string]*limEntry
}

type limEntry struct {
	l    *rate.Limiter
	seen time.Time
}

func NewLimiter(every time.Duration, burst int) *Limiter {
	l := &Limiter{r: rate.Every(every), burst: burst, entries: map[string]*limEntry{}}
	go l.gc()
	return l
}

func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		if len(l.entries) > 100000 { // memory bound under attack
			return false
		}
		e = &limEntry{l: rate.NewLimiter(l.r, l.burst)}
		l.entries[key] = e
	}
	e.seen = time.Now()
	return e.l.Allow()
}

func (l *Limiter) gc() {
	for range time.Tick(5 * time.Minute) {
		l.mu.Lock()
		for k, e := range l.entries {
			if time.Since(e.seen) > 30*time.Minute {
				delete(l.entries, k)
			}
		}
		l.mu.Unlock()
	}
}
