//go:build integration

package postgres

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func newTestStore(pool *pgxpool.Pool, callback func(point, operation string) error) *Store {
	return &Store{pool: pool, hooks: testHooks{callback: callback}}
}

func TestPostgresTestHooks(t *testing.T) {
	pool, _ := testDatabase(t)
	sentinel := errors.New("synthetic test fault")
	var reached bool
	store := newTestStore(pool, func(point, operation string) error {
		reached = point == "before_commit" && operation == "create"
		return sentinel
	})
	if !errors.Is(store.hooks.reach("before_commit", "create"), sentinel) || !reached {
		t.Fatal("test hook did not propagate controlled fault")
	}
	if err := New(pool).hooks.reach("before_commit", "create"); err != nil {
		t.Fatal("normal constructor enables test hooks")
	}
}
