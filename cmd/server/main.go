package main

import (
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"pugs-support/internal/auth"
	"pugs-support/internal/config"
	"pugs-support/internal/httpapi"
	"pugs-support/internal/store/postgres"
	"pugs-support/internal/support"

	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	os.Exit(run())
}

func run() int {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, err := config.Load()
	if err != nil {
		logger.Error("server configuration invalid")
		return 1
	}
	startup, cancel := context.WithTimeout(ctx, config.OperationTimeout)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(startup, cfg.Pool)
	if err != nil {
		logger.Error("server storage unavailable")
		return 1
	}
	defer pool.Close()
	if err := postgres.CheckRuntime(startup, pool); err != nil {
		logger.Error("server storage/schema/privileges invalid")
		return 1
	}
	hasher, err := auth.NewPasswords()
	if err != nil {
		logger.Error("server identity startup failed")
		return 1
	}
	clock := auth.RealClock{}
	store := postgres.New(pool)

	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           httpapi.NewAPI(auth.NewSessions(store, hasher, clock), support.NewService(store, clock), clock, logger),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		// Do not emit net/http diagnostics containing untrusted request data.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		logger.Error("server startup failed")
		return 1
	}
	logger.Info("server started", "address", server.Addr)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()

	select {
	case err := <-served:
		if !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server stopped unexpectedly")
			return 1
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			<-served
			logger.Error("server shutdown failed")
			return 1
		}
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server stopped unexpectedly")
			return 1
		}
	}
	logger.Info("server stopped")
	return 0
}
