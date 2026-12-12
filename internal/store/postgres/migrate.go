package postgres

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/001_initial.sql
var initialSchema string

func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(73584219)`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
version integer PRIMARY KEY, checksum text NOT NULL)`); err != nil {
		return err
	}
	hash := sha256.Sum256([]byte(initialSchema))
	expected := hex.EncodeToString(hash[:])
	rows, err := tx.Query(ctx, `SELECT version, checksum FROM schema_migrations ORDER BY version`)
	if err != nil {
		return err
	}
	var applied bool
	for rows.Next() {
		var version int
		var checksum string
		if err = rows.Scan(&version, &checksum); err != nil {
			rows.Close()
			return err
		}
		if version != 1 || checksum != expected {
			rows.Close()
			return errors.New("migration version/checksum mismatch")
		}
		applied = true
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	if !applied {
		if _, err = tx.Exec(ctx, initialSchema); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO schema_migrations(version, checksum) VALUES (1,$1)`, expected); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

var roleName = regexp.MustCompile(`^pugs_runtime(?:_[a-f0-9]{32})?$`)
var rolePassword = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// ProvisionRuntime is a trusted local setup operation, never exposed via HTTP.
// It refuses to modify an existing role/password. Identifiers are quoted; only a
// generated base64url password is allowed in CREATE ROLE (which cannot bind it).
func ProvisionRuntime(ctx context.Context, pool *pgxpool.Pool, name, password string) error {
	if !roleName.MatchString(name) || !rolePassword.MatchString(password) {
		return errors.New("invalid runtime role configuration")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var schema, database string
	if err = tx.QueryRow(ctx, `SELECT current_schema(), current_database()`).Scan(&schema, &database); err != nil {
		return err
	}
	role := pgx.Identifier{name}.Sanitize()
	if _, err = tx.Exec(ctx, `CREATE ROLE `+role+` LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD '`+password+`'`); err != nil {
		return err
	}
	for _, query := range []string{
		`REVOKE TEMPORARY ON DATABASE ` + pgx.Identifier{database}.Sanitize() + ` FROM PUBLIC`,
		`GRANT CONNECT ON DATABASE ` + pgx.Identifier{database}.Sanitize() + ` TO ` + role,
		`GRANT USAGE ON SCHEMA ` + pgx.Identifier{schema}.Sanitize() + ` TO ` + role,
		`GRANT SELECT ON users TO ` + role,
		`GRANT SELECT, INSERT, UPDATE ON sessions, tickets TO ` + role,
		`GRANT SELECT, INSERT ON public_messages, internal_notes TO ` + role,
	} {
		if _, err = tx.Exec(ctx, query); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
