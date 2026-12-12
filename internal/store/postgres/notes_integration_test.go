//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"pugs-support/internal/support"
)

func publicProjection(t *testing.T, ctx context.Context, svc *support.Service, actor support.Actor, id string) []byte {
	t.Helper()
	detail, err := svc.Detail(ctx, actor, id)
	if err != nil {
		t.Fatal(err)
	}
	list, err := svc.List(ctx, actor, support.PageInput{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	pages := map[string]any{"detail": detail, "list": list}
	for _, limit := range []int{20, 50} {
		page, err := svc.PublicHistory(ctx, actor, id, support.PageInput{Limit: limit})
		if err != nil {
			t.Fatal(err)
		}
		key := "twenty"
		if limit == 50 {
			key = "fifty"
		}
		pages[key] = page
		if page.NextCursor != nil {
			next, err := support.ParsePage(limit, *page.NextCursor, "messages", id)
			if err != nil {
				t.Fatal(err)
			}
			tail, err := svc.PublicHistory(ctx, actor, id, next)
			if err != nil {
				t.Fatal(err)
			}
			pages[key+"_next"] = tail
		}
	}
	data, err := json.Marshal(pages)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "internal-marker") {
		t.Fatal("internal data in public projection")
	}
	return data
}

func TestPostgresNotesProjection(t *testing.T) {
	pool, ctx, actors := fixture(t)
	clock := &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	svc := support.NewService(New(pool), clock)
	ticket, err := svc.CreateTicket(ctx, actors["a"], "synthetic", "first")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateTicket(ctx, actors["a"], "ordering control", "control"); err != nil {
		t.Fatal(err)
	}
	ticket, err = svc.Claim(ctx, actors["s1"], ticket.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	for range 50 {
		if _, err := svc.AppendPublic(ctx, actors["a"], ticket.ID, ticket.PublicRevision, "public"); err != nil {
			t.Fatal(err)
		}
		ticket.PublicRevision++
	}
	before := publicProjection(t, ctx, svc, actors["a"], ticket.ID)
	for range 3 {
		if _, err := svc.AppendNote(ctx, actors["s1"], ticket.ID, ticket.PublicRevision, "internal-marker"); err != nil {
			t.Fatal(err)
		}
	}
	after := publicProjection(t, ctx, svc, actors["a"], ticket.ID)
	if string(before) != string(after) {
		t.Fatal("CHECK-NOTES public list/detail/pages/cursors/derived fields changed")
	}
	t.Logf("CHECK-NOTES sequential sanitized baseline_sha256=%x result_sha256=%x; 51 public rows; page limits 20/50; 3 notes; equal public projections", sha256.Sum256(before), sha256.Sum256(after))
	if _, err := svc.AppendPublic(ctx, actors["a"], ticket.ID, ticket.PublicRevision, "author with old public revision"); err != nil {
		t.Fatal("note produced false author 409")
	}
	ticket.PublicRevision++
	ticket, err = svc.Transfer(ctx, actors["s1"], ticket.ID, ticket.PublicRevision, actors["s2"].ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.NoteHistory(ctx, actors["s1"], ticket.ID, support.PageInput{Limit: 20}); !errors.Is(err, support.ErrNotFound) {
		t.Fatal("transfer retained old note access")
	}
	notes, err := svc.NoteHistory(ctx, actors["s2"], ticket.ID, support.PageInput{Limit: 20})
	if err != nil || len(notes.Items) != 3 {
		t.Fatal("transfer lost notes")
	}
	ticket, err = svc.Close(ctx, actors["a"], ticket.ID, ticket.PublicRevision)
	if err != nil {
		t.Fatal(err)
	}
	publicProjection(t, ctx, svc, actors["a"], ticket.ID)
	if _, err := svc.NoteHistory(ctx, actors["a"], ticket.ID, support.PageInput{Limit: 20}); !errors.Is(err, support.ErrForbidden) {
		t.Fatal("close exposed notes")
	}
	ticket, err = svc.Reopen(ctx, actors["a"], ticket.ID, ticket.PublicRevision)
	if err != nil {
		t.Fatal(err)
	}
	publicProjection(t, ctx, svc, actors["a"], ticket.ID)
	if _, err := svc.NoteHistory(ctx, actors["a"], ticket.ID, support.PageInput{Limit: 20}); !errors.Is(err, support.ErrForbidden) {
		t.Fatal("reopen exposed notes")
	}
}
