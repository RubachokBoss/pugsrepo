// Package config validates the isolated educational deployment without exposing DSNs.
package config

import (
	"errors"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const OperationTimeout = 8 * time.Second

type Config struct {
	ListenAddr string
	Pool       *pgxpool.Config
}

func Load() (Config, error) { return FromEnv(os.Getenv) }

// FromEnv allows isolated tests; production always uses Load and real environment.
func FromEnv(getenv func(string) string) (Config, error) {
	addr := getenv("PUGS_LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	host, port, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	n, portErr := strconv.Atoi(port)
	if err != nil || portErr != nil || n < 1 || n > 65535 || ip == nil || (!ip.IsLoopback() && host != "0.0.0.0") {
		return Config{}, errors.New("invalid PUGS_LISTEN_ADDR: use loopback or container IPv4 wildcard with loopback host publish")
	}
	dsn := getenv("PUGS_DATABASE_URL")
	u, err := url.Parse(dsn)
	if err != nil || u == nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.User == nil {
		return Config{}, errors.New("invalid PUGS_DATABASE_URL")
	}
	password, hasPassword := u.User.Password()
	if u.User.Username() == "" || !hasPassword || password == "" || u.Fragment != "" || len(strings.TrimPrefix(u.Path, "/")) == 0 {
		return Config{}, errors.New("invalid PUGS_DATABASE_URL")
	}
	// This product is explicitly local-only, including storage. No external DB fallback.
	dbHost := u.Hostname()
	dbIP := net.ParseIP(dbHost)
	if dbHost != "db" && dbHost != "localhost" && (dbIP == nil || !dbIP.IsLoopback()) {
		return Config{}, errors.New("PUGS_DATABASE_URL must target the isolated local database")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return Config{}, errors.New("invalid PUGS_DATABASE_URL options")
	}
	for key, values := range query {
		if key != "sslmode" || len(values) != 1 {
			return Config{}, errors.New("invalid PUGS_DATABASE_URL options")
		}
	}
	switch query.Get("sslmode") {
	case "disable", "require", "verify-ca", "verify-full":
	default:
		return Config{}, errors.New("PUGS_DATABASE_URL requires explicit sslmode")
	}
	pool, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return Config{}, errors.New("invalid PUGS_DATABASE_URL")
	}
	pool.MaxConns = 8
	pool.ConnConfig.ConnectTimeout = OperationTimeout
	return Config{ListenAddr: addr, Pool: pool}, nil
}
