//go:build integration

package postgres

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"pugs-support/internal/support"
)

func TestPostgresAppendIsolation(t *testing.T) {
	pool, ctx, actors := fixture(t)
	clock := &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	svc := support.NewService(New(pool), clock)
	ticket, err := svc.CreateTicket(ctx, actors["a"], "synthetic", "first")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE tickets SET assignee_id=$2,state='in_progress',public_revision=2 WHERE id=$1`, ticket.ID, actors["s1"].ID); err != nil {
		t.Fatal(err)
	}
	before, err := svc.Detail(ctx, actors["a"], ticket.ID)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := svc.AppendNote(ctx, actors["s1"], ticket.ID, 2, "internal-marker"); err != nil {
			t.Fatal(err)
		}
	}
	after, err := svc.Detail(ctx, actors["a"], ticket.ID)
	if err != nil {
		t.Fatal(err)
	}
	one, _ := json.Marshal(before)
	two, _ := json.Marshal(after)
	if string(one) != string(two) {
		t.Fatal("note changed public card")
	}
	if _, err := svc.NoteHistory(ctx, actors["a"], ticket.ID, support.PageInput{Limit: 20}); !errors.Is(err, support.ErrForbidden) {
		t.Fatal("author read notes")
	}
	if _, err := svc.AppendNote(ctx, actors["a"], ticket.ID, 1, "forbidden"); !errors.Is(err, support.ErrForbidden) {
		t.Fatal("version leaked before note permission")
	}
	notes, err := svc.NoteHistory(ctx, actors["s1"], ticket.ID, support.PageInput{Limit: 20})
	if err != nil || len(notes.Items) != 2 {
		t.Fatal("assignee notes missing")
	}
	if _, err := svc.AppendPublic(ctx, actors["a"], ticket.ID, 2, "author reply"); err != nil {
		t.Fatal("note caused false public conflict")
	}
	if _, err := svc.AppendPublic(ctx, actors["a"], ticket.ID, 2, "stale reply"); !errors.Is(err, support.ErrConflict) {
		t.Fatal("stale public revision accepted")
	}
	updated, err := svc.Detail(ctx, actors["a"], ticket.ID)
	if err != nil || updated.PublicRevision != 3 || updated.PublicMessageCount != 2 {
		t.Fatal("public aggregate mismatch")
	}
	if _, err := pool.Exec(ctx, `UPDATE tickets SET state='closed' WHERE id=$1`, ticket.ID); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []support.Actor{actors["a"], actors["s1"]} {
		if _, err := svc.AppendPublic(ctx, actor, ticket.ID, 3, "closed"); !errors.Is(err, support.ErrConflict) {
			t.Fatal("closed write accepted")
		}
	}
	if _, err := svc.AppendNote(ctx, actors["s1"], ticket.ID, 3, "closed"); !errors.Is(err, support.ErrConflict) {
		t.Fatal("closed note accepted")
	}
	var public, internal int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM public_messages),(SELECT count(*) FROM internal_notes)`).Scan(&public, &internal); err != nil || public != 2 || internal != 2 {
		t.Fatal("refusal changed histories")
	}
}
