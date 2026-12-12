//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"pugs-support/internal/support"

	"github.com/jackc/pgx/v5/pgxpool"
)

func databaseState(t *testing.T, ctx context.Context, pool *pgxpool.Pool) string {
	t.Helper()
	var parts []string
	for _, table := range []string{"users", "sessions", "tickets", "public_messages", "internal_notes", "schema_migrations"} {
		var data string
		// Table names are fixed test constants, never external input.
		if err := pool.QueryRow(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text FROM `+table+` r`).Scan(&data); err != nil {
			t.Fatal("cannot snapshot tables")
		}
		parts = append(parts, data)
	}
	return strings.Join(parts, "\n")
}

func TestPostgresLifecycle(t *testing.T) {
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
	if _, err := svc.AppendPublic(ctx, actors["s1"], ticket.ID, 2, "public"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AppendNote(ctx, actors["s1"], ticket.ID, 3, "internal"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Transfer(ctx, actors["s1"], ticket.ID, 3, actors["s2"].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Close(ctx, actors["s2"], ticket.ID, 4); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Reopen(ctx, actors["a"], ticket.ID, 5); err != nil {
		t.Fatal(err)
	}
	fresh, err := pgxpool.NewWithConfig(ctx, pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	reader := support.NewService(New(fresh), clock)
	current, err := reader.Detail(ctx, actors["a"], ticket.ID)
	if err != nil || current.PublicRevision != 6 || current.PublicMessageCount != 2 || current.State != "in_progress" || current.AssigneeID == nil || *current.AssigneeID != actors["s2"].ID {
		t.Fatal("committed lifecycle not persisted across reconnect")
	}
	public, err := reader.PublicHistory(ctx, actors["a"], ticket.ID, support.PageInput{Limit: 20})
	if err != nil || len(public.Items) != 2 {
		t.Fatal("public history lost")
	}
	notes, err := reader.NoteHistory(ctx, actors["s2"], ticket.ID, support.PageInput{Limit: 20})
	if err != nil || len(notes.Items) != 1 || notes.Items[0].AuthorID != actors["s1"].ID {
		t.Fatal("internal context lost")
	}
}

func TestPostgresACL(t *testing.T) {
	pool, ctx, actors := fixture(t)
	svc := support.NewService(New(pool), &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)})
	tickets := map[string]support.Ticket{}
	for _, state := range []string{"new", "in_progress", "closed_assigned", "closed_unassigned"} {
		ticket, err := svc.CreateTicket(ctx, actors["a"], "synthetic", "first")
		if err != nil {
			t.Fatal(err)
		}
		if state == "in_progress" || state == "closed_assigned" {
			ticket, err = svc.Claim(ctx, actors["s1"], ticket.ID, 1)
			if err != nil {
				t.Fatal(err)
			}
		}
		if strings.HasPrefix(state, "closed") {
			ticket, err = svc.Close(ctx, actors["a"], ticket.ID, ticket.PublicRevision)
			if err != nil {
				t.Fatal(err)
			}
		}
		tickets[state] = ticket
	}
	for key, actor := range actors {
		list, err := svc.List(ctx, actor, support.PageInput{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		listed := map[string]bool{}
		for _, ticket := range list.Items {
			listed[ticket.ID] = true
		}
		for state, ticket := range tickets {
			read := key == "a" || (key == "s1" && state != "closed_unassigned") || (key == "s2" && state == "new")
			notes := key == "s1" && (state == "in_progress" || state == "closed_assigned")
			if listed[ticket.ID] != read {
				t.Fatal("list ACL mismatch")
			}
			before := databaseState(t, ctx, pool)
			_, detailErr := svc.Detail(ctx, actor, ticket.ID)
			_, publicErr := svc.PublicHistory(ctx, actor, ticket.ID, support.PageInput{Limit: 20})
			_, noteErr := svc.NoteHistory(ctx, actor, ticket.ID, support.PageInput{Limit: 20})
			for _, err := range []error{detailErr, publicErr} {
				if read && err != nil {
					t.Fatal("allowed public read refused")
				}
				if !read && !errors.Is(err, support.ErrNotFound) {
					t.Fatal("foreign public read not hidden")
				}
			}
			if notes && noteErr != nil {
				t.Fatal("assignee notes refused")
			}
			if !notes {
				want := support.ErrForbidden
				if !read {
					want = support.ErrNotFound
				}
				if !errors.Is(noteErr, want) {
					t.Fatal("notes ACL/error priority mismatch")
				}
			}
			if !read {
				if _, err := svc.AppendPublic(ctx, actor, ticket.ID, 1, "forbidden"); !errors.Is(err, support.ErrNotFound) {
					t.Fatal("inaccessible mutation disclosed state")
				}
				if _, err := svc.AppendNote(ctx, actor, ticket.ID, 1, "forbidden"); !errors.Is(err, support.ErrNotFound) {
					t.Fatal("inaccessible note mutation disclosed state")
				}
			}
			if !notes {
				_, _ = svc.AppendNote(ctx, actor, ticket.ID, ticket.PublicRevision, "forbidden")
			}
			if before != databaseState(t, ctx, pool) {
				t.Fatal("read/refusal changed a table")
			}
		}
	}
}
