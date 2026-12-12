package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pugs-support/internal/auth"
	"pugs-support/internal/ratelimit"
	"pugs-support/internal/support"
)

type SessionAPI interface {
	Login(context.Context, string, []byte) (auth.SessionResponse, error)
	Authenticate(context.Context, string) (support.Actor, error)
	Logout(context.Context, string) error
}

type api struct {
	sessions                  SessionAPI
	tickets                   *support.Service
	loginLimit, mutationLimit *ratelimit.Limiter
	logger                    *slog.Logger
}

// timeoutWriter corrects TimeoutHandler's default HTML header for JSON API timeouts.
type timeoutWriter struct{ http.ResponseWriter }

func (w timeoutWriter) WriteHeader(status int) {
	w.Header().Set("Cache-Control", "no-store")
	if status != 204 {
		w.Header().Set("Content-Type", "application/json")
	}
	w.ResponseWriter.WriteHeader(status)
}

func NewAPI(sessions SessionAPI, tickets *support.Service, clock ratelimit.Clock, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	a := &api{sessions: sessions, tickets: tickets, loginLimit: ratelimit.NewLogin(clock), mutationLimit: ratelimit.NewMutations(clock), logger: logger}
	health := NewHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path != "/api/v1" && !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			health.ServeHTTP(w, r)
			return
		}
		id := rand.Text()
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.serve(w, r, id) })
		http.TimeoutHandler(inner, 10*time.Second, string(errorBody("SERVICE_UNAVAILABLE", "Service unavailable", id))).ServeHTTP(timeoutWriter{w}, r)
	})
}

type route struct{ operation, id, allow string }

func findRoute(path, method string) route {
	switch path {
	case "/api/v1/sessions":
		return route{operation: "login", allow: "POST"}
	case "/api/v1/sessions/current":
		return route{operation: "logout", allow: "DELETE"}
	case "/api/v1/tickets":
		operation := "list"
		if method == "POST" {
			operation = "create"
		}
		return route{operation: operation, allow: "GET, POST"}
	}
	parts := strings.Split(path, "/")
	if len(parts) < 5 || len(parts) > 6 || parts[1] != "api" || parts[2] != "v1" || parts[3] != "tickets" || parts[4] == "" {
		return route{}
	}
	if len(parts) == 5 {
		return route{operation: "detail", id: parts[4], allow: "GET"}
	}
	switch parts[5] {
	case "messages", "notes":
		return route{operation: parts[5], id: parts[4], allow: "GET, POST"}
	case "claim", "transfer", "close", "reopen":
		return route{operation: parts[5], id: parts[4], allow: "POST"}
	}
	return route{}
}

func (a *api) log(operation, id string, status int) {
	if operation == "" {
		return
	}
	level := slog.LevelInfo
	if status >= 400 {
		level = slog.LevelWarn
	}
	if status >= 500 {
		level = slog.LevelError
	}
	a.logger.Log(context.Background(), level, "operation result", "type", operation, "outcome", strconv.Itoa(status), "request_id", id)
}

func (a *api) serve(w http.ResponseWriter, r *http.Request, id string) {
	route := findRoute(r.URL.Path, r.Method)
	status := 500
	defer func() {
		if recover() != nil {
			status = writeFailure(w, id, io.ErrUnexpectedEOF)
		}
		a.log(route.operation, id, status)
	}()
	w.Header().Set("Cache-Control", "no-store")
	data, err := readBody(w, r)
	if err != nil {
		status = writeFailure(w, id, err)
		return
	}
	if route.operation == "" {
		status = 404
		writeAPIError(w, id, 404, "NOT_FOUND", "Resource not found")
		return
	}
	allowed := false
	for _, method := range strings.Split(route.allow, ", ") {
		if method == r.Method {
			allowed = true
		}
	}
	if !allowed {
		status = 405
		w.Header().Set("Allow", route.allow)
		writeAPIError(w, id, 405, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}
	var actor support.Actor
	token := ""
	if route.operation != "login" {
		values := r.Header.Values("Authorization")
		if len(values) != 1 {
			status = writeFailure(w, id, auth.ErrUnauthenticated)
			return
		}
		scheme, value, ok := strings.Cut(values[0], " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || value == "" || strings.ContainsAny(value, " \t\r\n") {
			status = writeFailure(w, id, auth.ErrUnauthenticated)
			return
		}
		token = value
		actor, err = a.sessions.Authenticate(r.Context(), token)
		if err != nil {
			status = writeFailure(w, id, err)
			return
		}
		if r.Method == "POST" || r.Method == "DELETE" {
			if ok, retry := a.mutationLimit.Allow(actor.ID); !ok {
				w.Header().Set("Retry-After", strconv.Itoa(retry))
				status = writeFailure(w, id, auth.ErrHashBusy)
				return
			}
		}
	}
	if route.id != "" {
		route.id, err = support.NormalizeID(route.id)
		if err != nil {
			status = writeFailure(w, id, err)
			return
		}
	}
	if r.Method == "POST" {
		if err := jsonMediaType(r); err != nil {
			status = writeFailure(w, id, err)
			return
		}
	}
	if r.Method == "GET" || r.Method == "DELETE" {
		if err := noBody(data); err != nil {
			status = writeFailure(w, id, err)
			return
		}
	}
	if !(r.Method == "GET" && (route.operation == "list" || route.operation == "messages" || route.operation == "notes")) {
		if _, err := queryValues(r); err != nil {
			status = writeFailure(w, id, err)
			return
		}
	}
	result, responseStatus, err := a.dispatch(r, route, data, actor, token)
	if err != nil {
		status = writeFailure(w, id, err)
		return
	}
	status = responseStatus
	if status == 204 {
		w.WriteHeader(status)
		return
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		status = writeFailure(w, id, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func (a *api) dispatch(r *http.Request, route route, data []byte, actor support.Actor, token string) (any, int, error) {
	ctx := r.Context()
	switch route.operation {
	case "login":
		var input loginInput
		if err := decodeObject(data, []string{"login", "password"}, &input); err != nil {
			return nil, 0, err
		}
		login, err := auth.NormalizeLogin(input.Login)
		if err != nil || auth.ValidatePassword([]byte(input.Password)) != nil {
			return nil, 0, support.ErrInvalidInput
		}
		peer, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			peer = r.RemoteAddr
		}
		key := sha256.Sum256([]byte(login + "\x00" + peer))
		if ok, retry := a.loginLimit.Allow(hex.EncodeToString(key[:])); !ok {
			return nil, 0, &limitedError{retry: retry}
		}
		result, err := a.sessions.Login(ctx, login, []byte(input.Password))
		return result, 201, err
	case "logout":
		return nil, 204, a.sessions.Logout(ctx, token)
	case "create":
		var input createInput
		if err := decodeObject(data, []string{"title", "body"}, &input); err != nil {
			return nil, 0, err
		}
		result, err := a.tickets.CreateTicket(ctx, actor, input.Title, input.Body)
		return result, 201, err
	case "list":
		page, err := pageQuery(r, "tickets", "")
		if err != nil {
			return nil, 0, err
		}
		result, err := a.tickets.List(ctx, actor, page)
		return result, 200, err
	case "detail":
		result, err := a.tickets.Detail(ctx, actor, route.id)
		return result, 200, err
	case "messages", "notes":
		if r.Method == "GET" {
			page, err := pageQuery(r, route.operation, route.id)
			if err != nil {
				return nil, 0, err
			}
			if route.operation == "messages" {
				result, err := a.tickets.PublicHistory(ctx, actor, route.id, page)
				return result, 200, err
			}
			result, err := a.tickets.NoteHistory(ctx, actor, route.id, page)
			return result, 200, err
		}
		var input appendInput
		if err := decodeObject(data, []string{"body", "public_revision"}, &input); err != nil {
			return nil, 0, err
		}
		if route.operation == "messages" {
			result, err := a.tickets.AppendPublic(ctx, actor, route.id, input.Revision, input.Body)
			return result, 201, err
		}
		result, err := a.tickets.AppendNote(ctx, actor, route.id, input.Revision, input.Body)
		return result, 201, err
	case "transfer":
		var input transferInput
		if err := decodeObject(data, []string{"public_revision", "assignee_id"}, &input); err != nil {
			return nil, 0, err
		}
		result, err := a.tickets.Transfer(ctx, actor, route.id, input.Revision, input.AssigneeID)
		return result, 200, err
	default:
		var input revisionInput
		if err := decodeObject(data, []string{"public_revision"}, &input); err != nil {
			return nil, 0, err
		}
		var result support.Ticket
		var err error
		switch route.operation {
		case "claim":
			result, err = a.tickets.Claim(ctx, actor, route.id, input.Revision)
		case "close":
			result, err = a.tickets.Close(ctx, actor, route.id, input.Revision)
		case "reopen":
			result, err = a.tickets.Reopen(ctx, actor, route.id, input.Revision)
		}
		return result, 200, err
	}
}

type limitedError struct{ retry int }

func (*limitedError) Error() string { return "rate limited" }
