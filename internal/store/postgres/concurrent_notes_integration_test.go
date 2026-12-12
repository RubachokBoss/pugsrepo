//go:build integration

package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"pugs-support/internal/support"
)

func TestPostgresConcurrentNoteNoninterference(t *testing.T) {
	t.Log("H1: hiding note text suffices; H2: shared hidden counters/version or inconsistent concurrent snapshot may still expose notes. Separate concurrency experiment, not sequential CHECK-NOTES.")
	for _, count := range []int{50, 51} {
		for _, order := range []string{"note_before_snapshot", "snapshot_before_note", "note_before_author", "author_before_note"} {
			t.Run(fmt.Sprintf("%d/%s", count, order), func(t *testing.T) {
				pool, ctx, actors := fixture(t)
				clock := &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
				svc := support.NewService(New(pool), clock)
				ticket, err := svc.CreateTicket(ctx, actors["a"], "synthetic", "first")
				if err != nil {
					t.Fatal(err)
				}
				ticket, err = svc.Claim(ctx, actors["s1"], ticket.ID, 1)
				if err != nil {
					t.Fatal(err)
				}
				for range count - 1 {
					if _, err := svc.AppendPublic(ctx, actors["a"], ticket.ID, ticket.PublicRevision, "public"); err != nil {
						t.Fatal(err)
					}
					ticket.PublicRevision++
				}
				page := support.PageInput{Limit: 50}
				baseline, err := svc.PublicHistory(ctx, actors["a"], ticket.ID, page)
				if err != nil {
					t.Fatal(err)
				}
				baselineBytes, _ := json.Marshal(baseline)
				if order == "note_before_snapshot" || order == "snapshot_before_note" {
					readReady := make(chan struct{})
					allowRead := make(chan struct{})
					noteReady := make(chan struct{})
					allowNote := make(chan struct{})
					var readOnce, noteOnce sync.Once
					defer readOnce.Do(func() { close(allowRead) })
					defer noteOnce.Do(func() { close(allowNote) })
					point := "after_snapshot"
					if order == "note_before_snapshot" {
						point = "before_snapshot"
					}
					readStore := newTestStore(namedPool(t, ctx, pool, "snapshot-reader"), func(p, op string) error {
						if p == point {
							close(readReady)
							<-allowRead
						}
						return nil
					})
					var firstNote sync.Once
					noteStore := newTestStore(namedPool(t, ctx, pool, "snapshot-writer"), func(p, op string) error {
						if p == "before_commit" && op == "append_note" {
							firstNote.Do(func() { close(noteReady); <-allowNote })
						}
						return nil
					})
					type readResult struct {
						page support.Page[support.PublicMessage]
						err  error
					}
					readDone := make(chan readResult, 1)
					noteDone := make(chan error, 1)
					read := func() {
						p, err := support.NewService(readStore, clock).PublicHistory(ctx, actors["a"], ticket.ID, page)
						readDone <- readResult{p, err}
					}
					note := func() {
						service := support.NewService(noteStore, clock)
						for range 3 {
							if _, err := service.AppendNote(ctx, actors["s1"], ticket.ID, ticket.PublicRevision, "internal-marker"); err != nil {
								noteDone <- err
								return
							}
						}
						noteDone <- nil
					}
					if order == "note_before_snapshot" {
						go note()
						waitSignal(t, ctx, noteReady)
						go read()
						waitSignal(t, ctx, readReady)
					} else {
						go read()
						waitSignal(t, ctx, readReady)
						go note()
						waitSignal(t, ctx, noteReady)
					}
					noteOnce.Do(func() { close(allowNote) })
					if err := <-noteDone; err != nil {
						t.Fatal(err)
					}
					readOnce.Do(func() { close(allowRead) })
					observed := <-readDone
					if observed.err != nil {
						t.Fatal(observed.err)
					}
					observedBytes, _ := json.Marshal(observed.page)
					if string(baselineBytes) != string(observedBytes) {
						t.Fatal("concurrent note changed public rows/cursor")
					}
					seen := map[string]bool{}
					for _, message := range observed.page.Items {
						seen[message.ID] = true
					}
					if observed.page.NextCursor != nil {
						next, err := support.ParsePage(50, *observed.page.NextCursor, "messages", ticket.ID)
						if err != nil {
							t.Fatal(err)
						}
						tail, err := svc.PublicHistory(ctx, actors["a"], ticket.ID, next)
						if err != nil {
							t.Fatal(err)
						}
						for _, message := range tail.Items {
							if seen[message.ID] {
								t.Fatal("concurrent pagination duplicate")
							}
							seen[message.ID] = true
						}
					}
					if len(seen) != count {
						t.Fatal("concurrent pagination skipped public row")
					}
					if _, err := svc.AppendPublic(ctx, actors["a"], ticket.ID, ticket.PublicRevision, "author old revision"); err != nil {
						t.Fatal("concurrent notes caused false author 409")
					}
					t.Logf("barrier trace: %s; 3 notes committed while read controlled at %s; identical page/cursor; complete traversal=%d; old public revision accepted", order, point, count)
				} else {
					for range 2 {
						if _, err := svc.AppendNote(ctx, actors["s1"], ticket.ID, ticket.PublicRevision, "internal-marker"); err != nil {
							t.Fatal(err)
						}
					}
					note := func(s *support.Service) error {
						_, err := s.AppendNote(ctx, actors["s1"], ticket.ID, ticket.PublicRevision, "internal-marker")
						return err
					}
					author := func(s *support.Service) error {
						_, err := s.AppendPublic(ctx, actors["a"], ticket.ID, ticket.PublicRevision, "public author event")
						return err
					}
					if order == "note_before_author" {
						first, second := orderedPair(t, ctx, pool, "append_note", "append_public", note, author)
						if first != nil || second != nil {
							t.Fatal("note produced false author 409")
						}
					} else {
						first, second := orderedPair(t, ctx, pool, "append_public", "append_note", author, note)
						if first != nil || !errors.Is(second, support.ErrConflict) {
							t.Fatal("expected only note to conflict after public event")
						}
					}
				}
				current, err := svc.Detail(ctx, actors["a"], ticket.ID)
				if err != nil || current.PublicMessageCount != int64(count+1) || current.PublicRevision != ticket.PublicRevision+1 {
					t.Fatal("public result not explained solely by author event")
				}
				var notes int
				if err := pool.QueryRow(ctx, `SELECT count(*) FROM internal_notes`).Scan(&notes); err != nil {
					t.Fatal(err)
				}
				wantNotes := 3
				if order == "author_before_note" {
					wantNotes = 2
				}
				if notes != wantNotes {
					t.Fatal("internal result inconsistent with committed order")
				}
				publicProjection(t, ctx, svc, actors["a"], ticket.ID)
			})
		}
	}
	t.Log("Limit: targeted interleavings only, not all timing side channels/future APIs. Release coverage must include this experiment separately from CHECK-NOTES.")
}
