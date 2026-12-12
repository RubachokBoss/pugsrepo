//go:build integration

package postgres

import (
	"strings"
	"testing"

	"pugs-support/internal/auth"
)

func TestPostgresPasswordStorage(t *testing.T) {
	pool, ctx := testDatabase(t)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	hasher, err := auth.NewPasswords()
	if err != nil {
		t.Fatal(err)
	}
	password := []byte("synthetic-plaintext-marker")
	encoded, err := hasher.Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,login,role,password_hash) VALUES ('00000000-0000-4000-8000-000000000001','synthetic','user',$1)`, encoded); err != nil {
		t.Fatal("cannot store synthetic hash")
	}
	var row string
	if err := pool.QueryRow(ctx, `SELECT row_to_json(users)::text FROM users`).Scan(&row); err != nil || strings.Contains(row, string(password)) {
		t.Fatal("plaintext in test user storage")
	}
	var stored string
	if err := pool.QueryRow(ctx, `SELECT password_hash FROM users`).Scan(&stored); err != nil || stored != encoded {
		t.Fatal("stored password hash differs")
	}
}
