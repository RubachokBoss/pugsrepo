package httpapi

import (
	"bytes"
	"context"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"pugs-support/internal/auth"
	"pugs-support/internal/support"
)

type panicSessions struct{}

func (panicSessions) Login(context.Context, string, []byte) (auth.SessionResponse, error) {
	panic("synthetic-password-token-SQL-note-marker")
}
func (panicSessions) Authenticate(context.Context, string) (support.Actor, error) {
	panic("synthetic-password-token-SQL-note-marker")
}
func (panicSessions) Logout(context.Context, string) error { return nil }

func TestAPIRecoveryAndSafeDiagnostics(t *testing.T) {
	var logs bytes.Buffer
	handler := NewAPI(panicSessions{}, nil, auth.RealClock{}, slog.New(slog.NewJSONHandler(&logs, nil)))
	r := httptest.NewRequest("DELETE", "/api/v1/sessions/current?secret=synthetic-password-token-SQL-note-marker", nil)
	r.Header.Set("Authorization", "Bearer secret-marker")
	r.Header.Set("X-Request-ID", "synthetic-password-token-SQL-note-marker")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 500 || w.Header().Get("Content-Type") != "application/json" {
		t.Fatal("panic not safely recovered")
	}
	if w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("recovery error lacks nosniff")
	}
	for _, output := range []string{w.Body.String(), logs.String()} {
		if strings.Contains(output, "synthetic-password-token-SQL-note-marker") || strings.Contains(output, "secret-marker") || strings.Contains(output, "/api/") {
			t.Fatal("unsafe diagnostics")
		}
	}
}
