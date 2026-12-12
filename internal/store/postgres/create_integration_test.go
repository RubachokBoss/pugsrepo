//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"pugs-support/internal/support"

	"github.com/jackc/pgx/v5/pgxpool"
)

func fixture(t *testing.T) (*pgxpool.Pool, context.Context, map[string]support.Actor) {
	t.Helper()
	pool, ctx := testDatabase(t)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	actors := map[string]support.Actor{}
	for _, key := range []string{"a", "b", "s1", "s2"} {
		id, err := support.NewID()
		if err != nil {
			t.Fatal(err)
		}
		role := "user"
		if key == "s1" || key == "s2" {
			role = "specialist"
		}
		// Not a real credential: domain fixtures never call login; auth has separate tests.
		if _, err := pool.Exec(ctx, `INSERT INTO users VALUES($1,$2,$3,'domain-fixture-not-a-password')`, id, "fixture_"+key, role); err != nil {
			t.Fatal(err)
		}
		actors[key] = support.Actor{ID: id, Role: role}
	}
	return pool, ctx, actors
}

func TestPostgresCreateAtomic(t *testing.T) {
	pool, ctx, actors := fixture(t)
	clock := &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	svc := support.NewService(New(pool), clock)
	ticket, err := svc.CreateTicket(ctx, actors["a"], "  synthetic  ", " first message ")
	if err != nil {
		t.Fatal(err)
	}
	if ticket.AuthorID != actors["a"].ID || ticket.AssigneeID != nil || ticket.State != "new" || ticket.PublicRevision != 1 || ticket.PublicMessageCount != 1 || ticket.Title != "synthetic" {
		t.Fatal("invalid initial card")
	}
	var body string
	if err := pool.QueryRow(ctx, `SELECT body FROM public_messages WHERE ticket_id=$1 AND seq=1`, ticket.ID).Scan(&body); err != nil || body != "first message" {
		t.Fatal("first message missing")
	}
	fault := errors.New("controlled precommit fault")
	failed := support.NewService(newTestStore(pool, func(point, op string) error {
		if point == "after_insert" && op == "create" {
			return fault
		}
		return nil
	}), clock)
	if _, err := failed.CreateTicket(ctx, actors["a"], "rollback", "rollback"); !errors.Is(err, fault) {
		t.Fatal("fault not propagated")
	}
	if _, err := svc.CreateTicket(ctx, actors["s1"], "forbidden", "forbidden"); !errors.Is(err, support.ErrForbidden) {
		t.Fatal("specialist created card")
	}
	var tickets, messages int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM tickets),(SELECT count(*) FROM public_messages)`).Scan(&tickets, &messages); err != nil || tickets != 1 || messages != 1 {
		t.Fatal("partial write or failed request changed data")
	}
}
