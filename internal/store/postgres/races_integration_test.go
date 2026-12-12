//go:build integration

package postgres

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"pugs-support/internal/support"

	"github.com/jackc/pgx/v5/pgxpool"
)

func waitSignal(t *testing.T, ctx context.Context, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-ctx.Done():
		t.Fatal("controlled barrier timed out")
	}
}

func namedPool(t *testing.T, ctx context.Context, pool *pgxpool.Pool, name string) *pgxpool.Pool {
	t.Helper()
	cfg := pool.Config()
	cfg.ConnConfig.RuntimeParams["application_name"] = name
	result, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("cannot open controlled connection")
	}
	t.Cleanup(result.Close)
	return result
}

// orderedPair confirms the follower is blocked by the leader in PostgreSQL,
// not merely that two goroutines happened to start. No sleeps as synchronization.
func orderedPair(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaderOp, followerOp string, leader, follower func(*support.Service) error) (error, error) {
	t.Helper()
	id, err := support.NewID()
	if err != nil {
		t.Fatal(err)
	}
	clock := &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	locked := make(chan struct{})
	release := make(chan struct{})
	attempt := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	leaderStore := newTestStore(namedPool(t, ctx, pool, "leader-"+id), func(point, op string) error {
		if point == "after_lock" && op == leaderOp {
			close(locked)
			<-release
		}
		return nil
	})
	followerName := "follower-" + id
	followerStore := newTestStore(namedPool(t, ctx, pool, followerName), func(point, op string) error {
		if point == "before_lock" && op == followerOp {
			close(attempt)
		}
		return nil
	})
	first := make(chan error, 1)
	second := make(chan error, 1)
	go func() { first <- leader(support.NewService(leaderStore, clock)) }()
	select {
	case <-locked:
	case <-ctx.Done():
		t.Fatal("leader lock barrier timed out")
	}
	go func() { second <- follower(support.NewService(followerStore, clock)) }()
	select {
	case <-attempt:
	case <-ctx.Done():
		t.Fatal("follower start barrier timed out")
	}
	deadline := time.Now().Add(3 * time.Second)
	blocked := false
	for time.Now().Before(deadline) {
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND cardinality(pg_blocking_pids(pid))>0)`, followerName).Scan(&blocked); err != nil {
			t.Fatal("cannot observe lock wait")
		}
		if blocked {
			break
		}
	}
	if !blocked {
		t.Fatal("follower did not reach actual PostgreSQL lock wait")
	}
	t.Logf("barrier trace: %s locked -> %s confirmed DB lock wait -> leader commit -> follower fresh ACL/version", leaderOp, followerOp)
	releaseOnce.Do(func() { close(release) })
	return <-first, <-second
}

func TestPostgresRaces(t *testing.T) {
	for _, kind := range []string{"claim", "note_transfer", "close_transfer"} {
		for _, reverse := range []bool{false, true} {
			label := kind + "/forward"
			if reverse {
				label = kind + "/reverse"
			}
			t.Run(label, func(t *testing.T) {
				pool, ctx, actors := fixture(t)
				svc := support.NewService(New(pool), &fixedClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)})
				ticket, err := svc.CreateTicket(ctx, actors["a"], "synthetic", "first")
				if err != nil {
					t.Fatal(err)
				}
				if kind != "claim" {
					ticket, err = svc.Claim(ctx, actors["s1"], ticket.ID, 1)
					if err != nil {
						t.Fatal(err)
					}
				}
				var first, second error
				expectedState, expectedAssignee := "in_progress", actors["s1"].ID
				var expectedNotes int
				switch kind {
				case "claim":
					one, two := actors["s1"], actors["s2"]
					if reverse {
						one, two = two, one
					}
					expectedAssignee = one.ID
					first, second = orderedPair(t, ctx, pool, "claim", "claim", func(s *support.Service) error { _, err := s.Claim(ctx, one, ticket.ID, 1); return err }, func(s *support.Service) error { _, err := s.Claim(ctx, two, ticket.ID, 1); return err })
					if first != nil || !errors.Is(second, support.ErrNotFound) {
						t.Fatal("claim race not single-winner/404")
					}
				case "note_transfer":
					note := func(s *support.Service) error {
						_, err := s.AppendNote(ctx, actors["s1"], ticket.ID, 2, "internal")
						return err
					}
					transfer := func(s *support.Service) error {
						_, err := s.Transfer(ctx, actors["s1"], ticket.ID, 2, actors["s2"].ID)
						return err
					}
					expectedAssignee = actors["s2"].ID
					if reverse {
						first, second = orderedPair(t, ctx, pool, "transfer", "append_note", transfer, note)
						if first != nil || !errors.Is(second, support.ErrNotFound) {
							t.Fatal("note after revocation saved")
						}
					} else {
						expectedNotes = 1
						first, second = orderedPair(t, ctx, pool, "append_note", "transfer", note, transfer)
						if first != nil || second != nil {
							t.Fatal("note before transfer lost")
						}
					}
				case "close_transfer":
					close := func(s *support.Service) error { _, err := s.Close(ctx, actors["a"], ticket.ID, 2); return err }
					transfer := func(s *support.Service) error {
						_, err := s.Transfer(ctx, actors["s1"], ticket.ID, 2, actors["s2"].ID)
						return err
					}
					if reverse {
						expectedAssignee = actors["s2"].ID
						first, second = orderedPair(t, ctx, pool, "transfer", "close", transfer, close)
					} else {
						expectedState = "closed"
						first, second = orderedPair(t, ctx, pool, "close", "transfer", close, transfer)
					}
					if first != nil || !errors.Is(second, support.ErrConflict) {
						t.Fatal("close/transfer race lost version guard")
					}
				}
				current, err := svc.Detail(ctx, actors["a"], ticket.ID)
				if err != nil || current.AssigneeID == nil || *current.AssigneeID != expectedAssignee || current.State != expectedState || current.PublicMessageCount != 1 {
					t.Fatal("race broke aggregate/assignment")
				}
				expectedRevision := int64(3)
				if kind == "claim" {
					expectedRevision = 2
				}
				if current.PublicRevision != expectedRevision {
					t.Fatal("race lost public update")
				}
				var notes, messages int
				if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM internal_notes),(SELECT count(*) FROM public_messages)`).Scan(&notes, &messages); err != nil || notes != expectedNotes || messages != 1 {
					t.Fatal("race left partial/unauthorized history")
				}
				for key, actor := range actors {
					if actor.Role != "specialist" {
						continue
					}
					_, err := svc.Detail(ctx, actor, ticket.ID)
					if actor.ID == expectedAssignee {
						if err != nil {
							t.Fatal("current assignee lost access")
						}
					} else if !errors.Is(err, support.ErrNotFound) {
						t.Fatalf("non-assignee %s has post-commit access", key)
					}
				}
			})
		}
	}
}
