package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"pugs-support/internal/auth"
	"pugs-support/internal/config"
	"pugs-support/internal/store/postgres"

	"github.com/jackc/pgx/v5/pgxpool"
)

func execute(args []string, input io.Reader, output io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: supportctl migrate | create-user --login LOGIN --role user|specialist | runtime-role --name NAME; password from exact stdin bytes")
	}
	if args[0] == "health" && len(args) == 1 {
		client := &http.Client{Timeout: 3 * time.Second}
		response, err := client.Get("http://127.0.0.1:8080/healthz")
		if err != nil {
			return errors.New("HTTP liveness unavailable")
		}
		defer response.Body.Close()
		var payload map[string]string
		if response.StatusCode != 200 || json.NewDecoder(io.LimitReader(response.Body, 1024)).Decode(&payload) != nil || len(payload) != 1 || payload["status"] != "ok" {
			return errors.New("HTTP liveness invalid")
		}
		return nil
	}
	flags := flag.NewFlagSet("supportctl", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	login := flags.String("login", "", "synthetic login")
	role := flags.String("role", "", "user or specialist")
	name := flags.String("name", "", "runtime DB role")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errors.New("invalid command arguments")
	}
	if args[0] != "migrate" && args[0] != "create-user" && args[0] != "runtime-role" && args[0] != "check-runtime" {
		return errors.New("unknown command")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.OperationTimeout)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg.Pool)
	if err != nil {
		return errors.New("storage unavailable")
	}
	defer pool.Close()
	if args[0] == "check-runtime" {
		if flags.NFlag() != 0 {
			return errors.New("check-runtime takes no flags")
		}
		return postgres.CheckRuntime(ctx, pool)
	}
	if args[0] == "migrate" {
		if flags.NFlag() != 0 {
			return errors.New("migrate takes no flags")
		}
		if err := postgres.Migrate(ctx, pool); err != nil {
			return errors.New("migration failed; no automatic reset or down migration")
		}
		_, err := fmt.Fprintln(output, "migration ready")
		return err
	}
	password, err := io.ReadAll(io.LimitReader(input, 1025))
	if err != nil || len(password) > 1024 {
		return errors.New("invalid password input")
	}
	if args[0] == "runtime-role" {
		if *login != "" || *role != "" {
			return errors.New("invalid runtime-role arguments")
		}
		if err := postgres.ProvisionRuntime(ctx, pool, *name, string(password)); err != nil {
			return errors.New("runtime role setup failed; existing role/password never changed")
		}
		_, err := fmt.Fprintln(output, "runtime role created")
		return err
	}
	normalized, err := auth.NormalizeLogin(*login)
	if err != nil || auth.ValidatePassword(password) != nil || (*role != "user" && *role != "specialist") || *name != "" {
		return errors.New("invalid account input")
	}
	hasher, err := auth.NewPasswords()
	if err != nil {
		return errors.New("password service unavailable")
	}
	store := postgres.New(pool)
	user, found, err := store.LookupUser(ctx, normalized)
	if err != nil {
		return errors.New("account lookup failed")
	}
	if found {
		valid, err := hasher.Verify(user.PasswordHash, password)
		if err != nil || !valid || user.Actor.Role != *role {
			return errors.New("existing account differs; refusing role/password change")
		}
		_, err = fmt.Fprintln(output, "existing account unchanged")
		return err
	}
	encoded, err := hasher.Hash(password)
	if err != nil {
		return errors.New("password hashing failed")
	}
	if _, err := store.CreateUser(ctx, normalized, *role, encoded); err != nil {
		return errors.New("account creation failed")
	}
	_, err = fmt.Fprintln(output, "synthetic account created")
	return err
}

func main() {
	if err := execute(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
