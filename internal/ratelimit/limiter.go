package ratelimit

import (
	"math"
	"sync"
	"time"
)

type Clock interface{ Now() time.Time }

type Limiter struct {
	mu              sync.Mutex
	clock           Clock
	quota, capacity int
	keys            map[string][]time.Time
}

func NewLogin(clock Clock) *Limiter     { return newLimiter(clock, 5, 4096) }
func NewMutations(clock Clock) *Limiter { return newLimiter(clock, 30, 4096) }
func newLimiter(clock Clock, quota, capacity int) *Limiter {
	return &Limiter{clock: clock, quota: quota, capacity: capacity, keys: make(map[string][]time.Time)}
}

func active(times []time.Time, now time.Time) []time.Time {
	boundary := now.Add(-60 * time.Second)
	first := 0
	for first < len(times) && !times[first].After(boundary) {
		first++
	}
	return times[first:]
}

// Allow counts admitted arrivals (including subsequent rejected operations).
// Denied arrivals never extend the window or evict another active actor's quota.
func (l *Limiter) Allow(key string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	times := active(l.keys[key], now)
	if len(times) == 0 {
		delete(l.keys, key)
	}
	if len(times) >= l.quota {
		seconds := int(math.Ceil(times[0].Add(60 * time.Second).Sub(now).Seconds()))
		if seconds < 1 {
			seconds = 1
		}
		return false, seconds
	}
	if len(times) == 0 {
		// Evict expired keys lazily on insertion, retaining bounded memory.
		for old, values := range l.keys {
			if len(active(values, now)) == 0 {
				delete(l.keys, old)
			}
		}
		if len(l.keys) >= l.capacity {
			return false, 1
		}
	}
	kept := make([]time.Time, len(times), l.quota)
	copy(kept, times)
	l.keys[key] = append(kept, now)
	return true, 0
}
