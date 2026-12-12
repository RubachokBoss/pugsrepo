package main

import "testing"

func TestMissingDatabaseFailsClosed(t *testing.T) {
	t.Setenv("PUGS_DATABASE_URL", "")
	if code := run(); code != 1 {
		t.Fatal("server started without required storage")
	}
}
