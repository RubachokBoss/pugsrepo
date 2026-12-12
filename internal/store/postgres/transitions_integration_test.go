//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	"pugs-support/internal/support"
)

func TestPostgresClaimTransfer(t *testing.T) {
	pool, ctx, actors := fixture(t)
	svc := support.NewService(New(pool), &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)})
	ticket, err := svc.CreateTicket(ctx, actors["a"], "synthetic", "first")
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := svc.Claim(ctx, actors["s1"], ticket.ID, 1)
	if err != nil || claimed.AssigneeID == nil || *claimed.AssigneeID != actors["s1"].ID || claimed.PublicRevision != 2 || claimed.State != "in_progress" {
		t.Fatal("claim failed")
	}
	note, err := svc.AppendNote(ctx, actors["s1"], ticket.ID, 2, "synthetic-note")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{actors["s1"].ID, actors["a"].ID, "00000000-0000-4000-8000-000000000099"} {
		if _, err := svc.Transfer(ctx, actors["s1"], ticket.ID, 2, target); !errors.Is(err, support.ErrInvalidInput) {
			t.Fatal("invalid target accepted")
		}
	}
	transferred, err := svc.Transfer(ctx, actors["s1"], ticket.ID, 2, actors["s2"].ID)
	if err != nil || transferred.AuthorID != actors["a"].ID || *transferred.AssigneeID != actors["s2"].ID || transferred.PublicRevision != 3 {
		t.Fatal("transfer failed")
	}
	if _, err := svc.Detail(ctx, actors["s1"], ticket.ID); !errors.Is(err, support.ErrNotFound) {
		t.Fatal("old assignee retains detail")
	}
	if _, err := svc.AppendNote(ctx, actors["s1"], ticket.ID, 2, "denied"); !errors.Is(err, support.ErrNotFound) {
		t.Fatal("old revision overrides revocation")
	}
	if _, err := svc.NoteHistory(ctx, actors["s1"], ticket.ID, support.PageInput{Limit: 20}); !errors.Is(err, support.ErrNotFound) {
		t.Fatal("old assignee reads own notes")
	}
	notes, err := svc.NoteHistory(ctx, actors["s2"], ticket.ID, support.PageInput{Limit: 20})
	if err != nil || len(notes.Items) != 1 || notes.Items[0].ID != note.ID {
		t.Fatal("new assignee lost history")
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM internal_notes`).Scan(&count); err != nil || count != 1 {
		t.Fatal("refusal added note")
	}
}

func TestPostgresCloseReopen(t *testing.T) {
	pool, ctx, actors := fixture(t)
	svc := support.NewService(New(pool), &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)})
	for _, assigned := range []bool{false, true} {
		ticket, err := svc.CreateTicket(ctx, actors["a"], "synthetic", "first")
		if err != nil {
			t.Fatal(err)
		}
		if assigned {
			ticket, err = svc.Claim(ctx, actors["s1"], ticket.ID, 1)
			if err != nil {
				t.Fatal(err)
			}
		}
		closer := actors["a"]
		if assigned {
			closer = actors["s1"]
		}
		closed, err := svc.Close(ctx, closer, ticket.ID, ticket.PublicRevision)
		if err != nil || closed.State != "closed" || closed.PublicRevision != ticket.PublicRevision+1 {
			t.Fatal("close failed")
		}
		if assigned && (closed.AssigneeID == nil || *closed.AssigneeID != actors["s1"].ID) {
			t.Fatal("close lost assignee")
		}
		if !assigned && closed.AssigneeID != nil {
			t.Fatal("close introduced assignee")
		}
		if _, err := svc.Close(ctx, actors["a"], ticket.ID, closed.PublicRevision); !errors.Is(err, support.ErrConflict) {
			t.Fatal("repeated close accepted")
		}
		if assigned {
			if _, err := svc.Reopen(ctx, actors["s1"], ticket.ID, closed.PublicRevision); !errors.Is(err, support.ErrForbidden) {
				t.Fatal("specialist reopened")
			}
			if _, err := svc.Transfer(ctx, actors["s1"], ticket.ID, closed.PublicRevision, actors["s2"].ID); !errors.Is(err, support.ErrConflict) {
				t.Fatal("closed transfer accepted")
			}
		}
		reopened, err := svc.Reopen(ctx, actors["a"], ticket.ID, closed.PublicRevision)
		if err != nil || reopened.PublicRevision != closed.PublicRevision+1 {
			t.Fatal("reopen failed")
		}
		if assigned && (reopened.State != "in_progress" || reopened.AssigneeID == nil || *reopened.AssigneeID != actors["s1"].ID) {
			t.Fatal("TR-06 mismatch")
		}
		if !assigned && (reopened.State != "new" || reopened.AssigneeID != nil) {
			t.Fatal("TR-05 mismatch")
		}
		if _, err := svc.Reopen(ctx, actors["a"], ticket.ID, reopened.PublicRevision); !errors.Is(err, support.ErrConflict) {
			t.Fatal("repeated reopen accepted")
		}
		current, err := svc.Detail(ctx, actors["a"], ticket.ID)
		if err != nil || current.PublicRevision != reopened.PublicRevision {
			t.Fatal("refusal changed card")
		}
	}
}
