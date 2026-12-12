//go:build integration

// Package testutil exists only in integration builds, never in the runtime image.
package testutil

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func ParseTestConfig(dsn string) (*pgxpool.Config, error) {
	if dsn == "" {
		return nil, errors.New("integration requires PUGS_TEST_DATABASE_URL; refusing skip")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || !strings.HasSuffix(cfg.ConnConfig.Database, "_test") {
		return nil, errors.New("integration requires a valid dedicated _test database")
	}
	cfg.MaxConns = 8
	cfg.ConnConfig.ConnectTimeout = 8 * time.Second
	return cfg, nil
}

// Postgres creates only a uniquely owned schema, never clears an existing schema,
// never uses PUGS_DATABASE_URL and never drops a database or persistent volume.
func Postgres(t *testing.T) (*pgxpool.Pool, context.Context) {
	t.Helper()
	cfg, err := ParseTestConfig(os.Getenv("PUGS_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	admin, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("test database unavailable")
	}
	t.Cleanup(admin.Close)
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	schema := "pugs_test_" + hex.EncodeToString(id)
	if _, err = admin.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal("cannot create isolated test schema")
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		if _, err := admin.Exec(cleanup, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`); err != nil {
			t.Error("cannot clean owned test schema")
		}
	})
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("cannot open isolated test pool")
	}
	t.Cleanup(pool.Close)
	return pool, ctx
}
