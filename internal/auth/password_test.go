package auth

import (
	"errors"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCredentialValidation(t *testing.T) {
	login, err := NormalizeLogin("  Alice.Test  ")
	if err != nil || login != "alice.test" {
		t.Fatal("normalization failed")
	}
	for _, input := range []string{"ab", "1alice", "a b", "Админ", "Kelvin", "alice\x00", strings.Repeat("a", 33), "a\xffb"} {
		if _, err := NormalizeLogin(input); err == nil {
			t.Fatal("invalid login accepted")
		}
	}
	for _, input := range []string{strings.Repeat("a", 12), strings.Repeat("界", 128), "  password  "} {
		if err := ValidatePassword([]byte(input)); err != nil {
			t.Fatal("valid password rejected")
		}
	}
	for _, input := range []string{"short", strings.Repeat("a", 129), "invalid\xffpassword"} {
		if err := ValidatePassword([]byte(input)); err == nil {
			t.Fatal("invalid password accepted")
		}
	}
}

func TestPasswordHashCostAndVerification(t *testing.T) {
	p, err := NewPasswords()
	if err != nil {
		t.Fatal(err)
	}
	password := []byte("synthetic-password-marker")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	one, err := p.Hash(password)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Argon2id 64MiB/3/1: elapsed=%s allocated_bytes=%d (Go TotalAlloc delta, not RSS/DoS guarantee)", time.Since(start), after.TotalAlloc-before.TotalAlloc)
	two, err := p.Hash(password)
	if err != nil || one == two || strings.Contains(one, string(password)) || !strings.HasPrefix(one, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatal("unsafe password encoding/salt")
	}
	for _, tc := range []struct {
		hash     string
		password []byte
		want     bool
	}{
		{one, password, true},
		{one, []byte("wrong-synthetic-password"), false},
		{one, []byte(" synthetic-password-marker"), false},
		{"", password, false},
	} {
		ok, err := p.Verify(tc.hash, tc.password)
		if err != nil || ok != tc.want {
			t.Fatal("password verification mismatch")
		}
	}
	if _, err := p.Verify("malformed", password); !errors.Is(err, ErrPasswordHash) {
		t.Fatal("malformed hash accepted")
	}
	if len(p.slots) != 0 {
		t.Fatal("slots not released on error")
	}
}

func TestPasswordHashSlots(t *testing.T) {
	p, err := NewPasswords()
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var calls atomic.Int32
	p.derive = func(password, salt []byte) []byte {
		calls.Add(1)
		started <- struct{}{}
		<-release
		return make([]byte, 32)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := p.Hash([]byte("synthetic-password")); results <- err }()
	}
	<-started
	<-started
	if _, err := p.Hash([]byte("synthetic-password")); !errors.Is(err, ErrHashBusy) || calls.Load() != 2 {
		t.Fatal("third hash started")
	}
	close(release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if len(p.slots) != 0 {
		t.Fatal("slots leaked")
	}
}
