//go:build integration

package testutil

import "testing"

func TestPostgresHarnessSafety(t *testing.T) {
	for _, dsn := range []string{"", "%bad", "postgres://synthetic:marker@db/runtime", "postgres://synthetic:marker@db/test_runtime"} {
		if _, err := ParseTestConfig(dsn); err == nil {
			t.Fatal("unsafe test configuration accepted")
		}
	}
	first, ctx := Postgres(t)
	second, _ := Postgres(t)
	var one, two string
	if err := first.QueryRow(ctx, `SELECT current_schema()`).Scan(&one); err != nil {
		t.Fatal(err)
	}
	if err := second.QueryRow(ctx, `SELECT current_schema()`).Scan(&two); err != nil {
		t.Fatal(err)
	}
	if one == two {
		t.Fatal("fixtures share schema")
	}
	if _, err := first.Exec(ctx, `CREATE TABLE owned_marker (id integer)`); err != nil {
		t.Fatal(err)
	}
	var absent bool
	if err := second.QueryRow(ctx, `SELECT to_regclass('owned_marker') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("fixture sees another fixture's table")
	}
}
