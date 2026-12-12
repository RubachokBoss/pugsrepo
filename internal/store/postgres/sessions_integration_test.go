//go:build integration

package postgres

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"pugs-support/internal/auth"
)

type fixedClock struct{ now time.Time }

func (c *fixedClock) Now() time.Time { return c.now }

func TestPostgresSessions(t *testing.T) {
	pool, ctx := testDatabase(t)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	hasher, err := auth.NewPasswords()
	if err != nil {
		t.Fatal(err)
	}
	password := []byte("synthetic-password-marker")
	encoded, err := hasher.Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users VALUES('00000000-0000-4000-8000-000000000001','alice','user',$1)`, encoded); err != nil {
		t.Fatal(err)
	}
	clock := &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	service := auth.NewSessions(New(pool), hasher, clock)
	one, err := service.Login(ctx, " ALICE ", password)
	if err != nil || one.ExpiresAt.Sub(clock.now) != 8*time.Hour || len(one.Token) != 43 {
		t.Fatal("login/expiry failed")
	}
	two, err := service.Login(ctx, "alice", password)
	if err != nil || two.Token == one.Token {
		t.Fatal("tokens not unique")
	}
	hash := sha256.Sum256([]byte(one.Token))
	var stored []byte
	if err := pool.QueryRow(ctx, `SELECT token_hash FROM sessions WHERE token_hash=$1`, hash[:]).Scan(&stored); err != nil || string(stored) == one.Token {
		t.Fatal("raw session token stored")
	}
	actor, err := service.Authenticate(ctx, one.Token)
	if err != nil || actor.ID != one.Actor.ID || actor.Role != "user" {
		t.Fatal("server identity mismatch")
	}
	for _, login := range []string{"alice", "unknown"} {
		if _, err := service.Login(ctx, login, []byte("wrong-synthetic-password")); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatal("credential failure differs")
		}
	}
	for _, token := range []string{"", "invalid", one.Token[:42] + "!"} {
		if _, err := service.Authenticate(ctx, token); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatal("invalid token authenticated")
		}
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- service.Logout(ctx, one.Token) }()
	}
	successes := 0
	for range 2 {
		err := <-results
		if err == nil {
			successes++
		} else if !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatal("unexpected logout failure")
		}
	}
	if successes != 1 {
		t.Fatal("concurrent logout must have one revocation")
	}
	if _, err := service.Authenticate(ctx, one.Token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatal("revoked session accepted")
	}
	if _, err := service.Authenticate(ctx, two.Token); err != nil {
		t.Fatal("logout revoked another session")
	}
	clock.now = two.ExpiresAt
	if _, err := service.Authenticate(ctx, two.Token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatal("session accepted at expiry")
	}
}
