package httpapi

import (
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type ipBudget struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type requestLimiter struct {
	mu          sync.Mutex
	clients     map[string]ipBudget
	nextCleanup time.Time
}

func newLimiter() *requestLimiter {
	return &requestLimiter{clients: make(map[string]ipBudget)}
}

func (l *requestLimiter) allow(address string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.After(l.nextCleanup) {
		for address, budget := range l.clients {
			if now.Sub(budget.lastSeen) > 5*time.Minute {
				delete(l.clients, address)
			}
		}
		l.nextCleanup = now.Add(time.Minute)
	}
	budget, ok := l.clients[address]
	if !ok {
		if len(l.clients) >= 10_000 {
			return false
		}
		budget.limiter = rate.NewLimiter(rate.Every(time.Second), 12)
	}
	budget.lastSeen = now
	l.clients[address] = budget
	return budget.limiter.AllowN(now, 1)
}

func (l *requestLimiter) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		address, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			address = r.RemoteAddr
		}
		if !l.allow(address) {
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too_many_requests"})
			return
		}
		next(w, r)
	}
}

func withCapacity(slots chan struct{}, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			next(w, r)
		default:
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "try_again"})
		}
	}
}
