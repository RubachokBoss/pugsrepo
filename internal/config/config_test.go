package config

import (
	"strings"
	"testing"
)

func TestConfiguration(t *testing.T) {
	dsn := "postgres://runtime:synthetic-marker@db:5432/pugs?sslmode=disable"
	for _, tc := range []struct {
		name, dsn, addr string
		valid           bool
	}{
		{"default", dsn, "", true},
		{"container", dsn, "0.0.0.0:8080", true},
		{"ipv6-loopback", strings.Replace(dsn, "db:5432", "[::1]:5432", 1), "[::1]:8080", true},
		{"local-db", strings.Replace(dsn, "db:5432", "127.0.0.1:5432", 1), "127.0.0.1:9090", true},
		{"required", "", "", false},
		{"bad-url", "%synthetic-marker", "", false},
		{"scheme", strings.Replace(dsn, "postgres:", "http:", 1), "", false},
		{"external-db", strings.Replace(dsn, "@db:", "@example.com:", 1), "", false},
		{"missing-password", "postgres://runtime@db/pugs?sslmode=disable", "", false},
		{"missing-database", "postgres://runtime:synthetic-marker@db/?sslmode=disable", "", false},
		{"missing-ssl", "postgres://runtime:synthetic-marker@db/pugs", "", false},
		{"unsafe-ssl-fallback", strings.Replace(dsn, "disable", "prefer", 1), "", false},
		{"duplicate-option", dsn + "&sslmode=require", "", false},
		{"unknown-option", dsn + "&pool_max_conns=999", "", false},
		{"fragment", dsn + "#synthetic-marker", "", false},
		{"public-bind", dsn, "192.168.1.1:8080", false},
		{"implicit-wildcard", dsn, ":8080", false},
		{"ipv6-wildcard", dsn, "[::]:8080", false},
		{"zero-port", dsn, "127.0.0.1:0", false},
		{"invalid-port", dsn, "127.0.0.1:65536", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := FromEnv(func(key string) string {
				if key == "PUGS_DATABASE_URL" {
					return tc.dsn
				}
				if key == "PUGS_LISTEN_ADDR" {
					return tc.addr
				}
				return ""
			})
			if (err == nil) != tc.valid {
				t.Fatalf("valid = %v, error = %v", tc.valid, err)
			}
			if err != nil && (strings.Contains(err.Error(), "synthetic-marker") || strings.Contains(err.Error(), "postgres://")) {
				t.Fatal("configuration error exposes secret")
			}
			if err == nil && (cfg.Pool.MaxConns != 8 || cfg.Pool.ConnConfig.ConnectTimeout != OperationTimeout) {
				t.Fatal("fixed pool limits not applied")
			}
		})
	}
}
