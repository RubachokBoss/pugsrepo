//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	"pugs-support/internal/support"
)

func TestPostgresPagination(t *testing.T) {
	pool, ctx, actors := fixture(t)
	clock := &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	svc := support.NewService(New(pool), clock)
	wanted := map[string]bool{}
	var ticket support.Ticket
	for range 51 {
		var err error
		ticket, err = svc.CreateTicket(ctx, actors["a"], "same timestamp", "public")
		if err != nil {
			t.Fatal(err)
		}
		wanted[ticket.ID] = true
		if _, err := svc.CreateTicket(ctx, actors["b"], "other author", "other"); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	cursor := ""
	for {
		page, err := support.ParsePage(20, cursor, "tickets", "")
		if err != nil {
			t.Fatal(err)
		}
		got, err := svc.List(ctx, actors["a"], page)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range got.Items {
			if seen[item.ID] || !wanted[item.ID] || item.AuthorID != actors["a"].ID {
				t.Fatal("duplicate/foreign row")
			}
			seen[item.ID] = true
		}
		if got.NextCursor == nil {
			break
		}
		cursor = *got.NextCursor
	}
	if len(seen) != 51 {
		t.Fatal("missing cards")
	}
	for seq := int64(2); seq <= 51; seq++ {
		id, err := support.NewID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO public_messages VALUES($1,$2,$3,$4,'public',$5)`, id, ticket.ID, actors["a"].ID, seq, clock.now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE tickets SET public_message_count=51,public_revision=51 WHERE id=$1`, ticket.ID); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{20, 50} {
		cursor = ""
		messages := map[string]bool{}
		for {
			page, err := support.ParsePage(limit, cursor, "messages", ticket.ID)
			if err != nil {
				t.Fatal(err)
			}
			got, err := svc.PublicHistory(ctx, actors["a"], ticket.ID, page)
			if err != nil {
				t.Fatal(err)
			}
			for _, message := range got.Items {
				if messages[message.ID] {
					t.Fatal("duplicate history row")
				}
				messages[message.ID] = true
			}
			if got.NextCursor == nil {
				break
			}
			cursor = *got.NextCursor
		}
		if len(messages) != 51 {
			t.Fatal("missing equal-timestamp messages")
		}
	}
	if _, err := svc.Detail(ctx, actors["b"], ticket.ID); !errors.Is(err, support.ErrNotFound) {
		t.Fatal("foreign detail readable")
	}
	if _, err := svc.PublicHistory(ctx, actors["b"], ticket.ID, support.PageInput{Limit: 20}); !errors.Is(err, support.ErrNotFound) {
		t.Fatal("foreign history readable")
	}
	if _, err := svc.Detail(ctx, actors["s1"], ticket.ID); err != nil {
		t.Fatal("new unassigned inaccessible")
	}
}
