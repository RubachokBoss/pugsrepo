//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	"pugs-support/internal/support"
)

func TestPostgresRollback(t *testing.T) {
	pool, ctx, actors := fixture(t)
	clock := &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	svc := support.NewService(New(pool), clock)
	ticket, err := svc.CreateTicket(ctx, actors["a"], "synthetic", "first")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Claim(ctx, actors["s1"], ticket.ID, 1); err != nil {
		t.Fatal(err)
	}
	fault := errors.New("synthetic precommit fault")
	for _, operation := range []string{"append_public", "append_note", "close", "transfer"} {
		before := databaseState(t, ctx, pool)
		failed := support.NewService(newTestStore(pool, func(point, op string) error {
			if op == operation && (point == "after_insert" || point == "before_commit") {
				return fault
			}
			return nil
		}), clock)
		var err error
		switch operation {
		case "append_public":
			_, err = failed.AppendPublic(ctx, actors["a"], ticket.ID, 2, "must rollback")
		case "append_note":
			_, err = failed.AppendNote(ctx, actors["s1"], ticket.ID, 2, "must rollback")
		case "close":
			_, err = failed.Close(ctx, actors["a"], ticket.ID, 2)
		case "transfer":
			_, err = failed.Transfer(ctx, actors["s1"], ticket.ID, 2, actors["s2"].ID)
		}
		if !errors.Is(err, fault) {
			t.Fatal("controlled fault did not reach transaction")
		}
		if databaseState(t, ctx, pool) != before {
			t.Fatal("precommit failure left partial data")
		}
	}
	if _, err := svc.AppendPublic(ctx, actors["a"], ticket.ID, 2, "committed"); err != nil {
		t.Fatal(err)
	}
	var count, revision int64
	if err := pool.QueryRow(ctx, `SELECT public_message_count,public_revision FROM tickets WHERE id=$1`, ticket.ID).Scan(&count, &revision); err != nil || count != 2 || revision != 3 {
		t.Fatal("successful write missing after rollback")
	}
}

func TestPostgresInputAndDiagnostics(t *testing.T) {
	pool, ctx, actors := fixture(t)
	svc := support.NewService(New(pool), &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)})
	fragment := `'); DROP TABLE internal_notes; -- synthetic`
	ticket, err := svc.CreateTicket(ctx, actors["a"], fragment, fragment)
	if err != nil {
		t.Fatal("SQL fragment was not treated as data")
	}
	got, err := svc.Detail(ctx, actors["a"], ticket.ID)
	if err != nil || got.Title != fragment {
		t.Fatal("SQL-like title changed")
	}
	public, err := svc.PublicHistory(ctx, actors["a"], ticket.ID, support.PageInput{Limit: 20})
	if err != nil || len(public.Items) != 1 || public.Items[0].Body != fragment {
		t.Fatal("SQL-like message changed")
	}
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('internal_notes') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		t.Fatal("SQL fragment executed")
	}
}
