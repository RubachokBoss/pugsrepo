package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"pugs-support/internal/auth"
	"pugs-support/internal/support"

	"github.com/jackc/pgx/v5/pgconn"
)

func classify(err error) (int, string, string) {
	var limited *limitedError
	if errors.As(err, &limited) {
		return 429, "RATE_LIMITED", "Rate limited"
	}
	switch {
	case errors.Is(err, support.ErrInvalidInput), errors.Is(err, auth.ErrInvalidCredentials):
		return 400, "INVALID_INPUT", "Invalid input"
	case errors.Is(err, auth.ErrUnauthenticated):
		return 401, "UNAUTHENTICATED", "Authentication required"
	case errors.Is(err, support.ErrForbidden):
		return 403, "FORBIDDEN", "Operation forbidden"
	case errors.Is(err, support.ErrNotFound):
		return 404, "NOT_FOUND", "Resource not found"
	case errors.Is(err, support.ErrConflict):
		return 409, "CONFLICT", "State or public revision conflict"
	case errors.Is(err, errPayloadTooLarge):
		return 413, "PAYLOAD_TOO_LARGE", "Payload too large"
	case errors.Is(err, auth.ErrHashBusy):
		return 429, "RATE_LIMITED", "Rate limited"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return 503, "SERVICE_UNAVAILABLE", "Service unavailable"
	}
	var connect *pgconn.ConnectError
	var db *pgconn.PgError
	if errors.As(err, &connect) || (errors.As(err, &db) && (strings.HasPrefix(db.Code, "08") || db.Code == "57P01" || db.Code == "53300")) {
		return 503, "SERVICE_UNAVAILABLE", "Service unavailable"
	}
	return 500, "INTERNAL_ERROR", "Internal error"
}

func errorBody(code, message, id string) []byte {
	// This allowlist is the entire serialized diagnostic surface.
	data, _ := json.Marshal(struct {
		Error struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			RequestID string `json:"request_id"`
		} `json:"error"`
	}{
		Error: struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			RequestID string `json:"request_id"`
		}{code, message, id}})
	return data
}

func writeFailure(w http.ResponseWriter, id string, err error) int {
	var limited *limitedError
	if errors.As(err, &limited) {
		w.Header().Set("Retry-After", strconv.Itoa(limited.retry))
	}
	status, code, message := classify(err)
	writeAPIError(w, id, status, code, message)
	return status
}

func writeAPIError(w http.ResponseWriter, id string, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if status == 401 {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	if status == 429 && w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	_, _ = w.Write(errorBody(code, message, id))
}
