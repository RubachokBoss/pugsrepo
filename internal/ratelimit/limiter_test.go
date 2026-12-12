package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

func TestSlidingWindow(t *testing.T) {
	for _, quota := range []int{5, 30} {
		t.Run(fmt.Sprint(quota), func(t *testing.T) {
			clock := &fakeClock{now: time.Unix(1000, 0)}
			l := newLimiter(clock, quota, 4096)
			for range quota {
				if ok, _ := l.Allow("one"); !ok {
					t.Fatal("limit too early")
				}
			}
			if ok, retry := l.Allow("one"); ok || retry != 60 {
				t.Fatal("over-limit not rejected")
			}
			if ok, _ := l.Allow("other"); !ok {
				t.Fatal("another actor blocked")
			}
			clock.now = clock.now.Add(59 * time.Second)
			if ok, retry := l.Allow("one"); ok || retry != 1 {
				t.Fatal("window not sliding")
			}
			clock.now = clock.now.Add(time.Second)
			if ok, _ := l.Allow("one"); !ok {
				t.Fatal("denial extended window")
			}
		})
	}
}

func TestBoundedKeysAndEviction(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	l := newLimiter(clock, 5, 2)
	l.Allow("one")
	l.Allow("two")
	if ok, _ := l.Allow("three"); ok || len(l.keys) != 2 {
		t.Fatal("active quota evicted/unbounded keys")
	}
	clock.now = clock.now.Add(60 * time.Second)
	if ok, _ := l.Allow("three"); !ok || len(l.keys) != 1 {
		t.Fatal("expired keys not evicted")
	}
}

func TestConcurrentQuota(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	l := NewMutations(clock)
	results := make(chan bool, 100)
	for range 100 {
		go func() { ok, _ := l.Allow("one"); results <- ok }()
	}
	admitted := 0
	for range 100 {
		if <-results {
			admitted++
		}
	}
	if admitted != 30 {
		t.Fatal("non-atomic quota")
	}
}
