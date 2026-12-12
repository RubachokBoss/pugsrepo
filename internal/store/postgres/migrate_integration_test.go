//go:build integration

package postgres

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"pugs-support/internal/testutil"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func testDatabase(t *testing.T) (*pgxpool.Pool, context.Context) {
	t.Helper()
	return testutil.Postgres(t)
}

func TestPostgresMigration(t *testing.T) {
	pool, ctx := testDatabase(t)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal("repeat migration failed", err)
	}
	var tables int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_schema=current_schema()`).Scan(&tables); err != nil || tables != 6 {
		t.Fatalf("expected six tables; got %d", tables)
	}
	if _, err := pool.Exec(ctx, `UPDATE schema_migrations SET checksum='mismatch'`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err == nil {
		t.Fatal("checksum mismatch accepted")
	}
	var checksum string
	if err := pool.QueryRow(ctx, `SELECT checksum FROM schema_migrations WHERE version=1`).Scan(&checksum); err != nil || checksum != "mismatch" {
		t.Fatal("mismatch silently overwritten")
	}
}

func TestPostgresRuntimePrivileges(t *testing.T) {
	pool, ctx := testDatabase(t)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	name := "pugs_runtime_" + strings.TrimPrefix(schema, "pugs_test_")
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	password := base64.RawURLEncoding.EncodeToString(secret)
	if err := ProvisionRuntime(ctx, pool, name, password); err != nil {
		t.Fatal("runtime provisioning failed")
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		role := pgx.Identifier{name}.Sanitize()
		if _, err := pool.Exec(cleanup, `DROP OWNED BY `+role+`; DROP ROLE `+role); err != nil {
			t.Error("cannot clean owned test role")
		}
	})
	if err := ProvisionRuntime(ctx, pool, name, password); err == nil {
		t.Fatal("existing runtime credentials overwritten")
	}
	cfg := pool.Config()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = name, password
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("cannot connect runtime")
	}
	t.Cleanup(runtime.Close)
	if err := CheckRuntime(ctx, runtime); err != nil {
		t.Fatal("valid runtime role rejected")
	}
	if err := CheckRuntime(ctx, pool); err == nil {
		t.Fatal("admin role accepted for runtime")
	}
	var superuser, createDB, createRole bool
	if err := runtime.QueryRow(ctx, `SELECT rolsuper,rolcreatedb,rolcreaterole FROM pg_roles WHERE rolname=current_user`).Scan(&superuser, &createDB, &createRole); err != nil || superuser || createDB || createRole {
		t.Fatal("runtime has elevated privileges")
	}
	for _, query := range []string{`SELECT id FROM users`, `SELECT id FROM tickets`, `SELECT token_hash FROM sessions`, `SELECT id FROM public_messages`, `SELECT id FROM internal_notes`} {
		if _, err := runtime.Exec(ctx, query); err != nil {
			t.Fatal("runtime lacks required read access")
		}
	}
	for _, query := range []string{`CREATE TABLE forbidden(id integer)`, `CREATE TEMP TABLE forbidden(id integer)`, `CREATE ROLE forbidden`, `DELETE FROM tickets`, `UPDATE users SET role='specialist'`, `SELECT * FROM schema_migrations`} {
		_, err := runtime.Exec(ctx, query)
		pgerr, ok := err.(*pgconn.PgError)
		if !ok || pgerr.Code != "42501" {
			t.Fatalf("expected insufficient privilege for controlled query, got %T", err)
		}
	}
}
