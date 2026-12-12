//go:build integration

package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pugs-support/internal/auth"
	"pugs-support/internal/store/postgres"
	"pugs-support/internal/support"
	"pugs-support/internal/testutil"
)

func TestPostgresHTTPAPI(t *testing.T) {
	pool, ctx := testutil.Postgres(t)
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	hasher, err := auth.NewPasswords()
	if err != nil {
		t.Fatal(err)
	}
	store := postgres.New(pool)
	password := "synthetic-test-password"
	for _, login := range []string{"alice", "bob", "specialist1", "specialist2"} {
		role := "user"
		if strings.HasPrefix(login, "specialist") {
			role = "specialist"
		}
		encoded, err := hasher.Hash([]byte(password))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.CreateUser(ctx, login, role, encoded); err != nil {
			t.Fatal(err)
		}
	}
	clock := auth.RealClock{}
	server := httptest.NewServer(NewAPI(auth.NewSessions(store, hasher, clock), support.NewService(store, clock), clock, nil))
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 15 * time.Second
	request := func(method, path, token, body string, want int) []byte {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if method == "POST" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-Request-ID", "untrusted-secret-marker")
		req.Header.Set("X-Forwarded-For", support.EncodeCursor(support.Cursor{Version: 1, Kind: body}))
		response, err := client.Do(req)
		if err != nil {
			t.Fatal("HTTP request failed")
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != want {
			t.Fatalf("method=%s path-template test expected=%d got=%d", method, want, response.StatusCode)
		}
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("API response cacheable")
		}
		if response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("API response lacks nosniff")
		}
		if want == 401 && response.Header.Get("WWW-Authenticate") != "Bearer" {
			t.Fatal("401 header missing")
		}
		if want == 429 && response.Header.Get("Retry-After") == "" {
			t.Fatal("429 header missing")
		}
		if want == 204 && len(data) != 0 {
			t.Fatal("204 has body")
		}
		if bytes.Contains(data, []byte("untrusted-secret-marker")) {
			t.Fatal("client request ID trusted")
		}
		return data
	}
	tokens := map[string]string{}
	actors := map[string]support.Actor{}
	for _, login := range []string{"alice", "bob", "specialist1", "specialist2"} {
		body, _ := json.Marshal(map[string]string{"login": login, "password": password})
		var response auth.SessionResponse
		if err := json.Unmarshal(request("POST", "/api/v1/sessions", "", string(body), 201), &response); err != nil {
			t.Fatal(err)
		}
		tokens[login] = response.Token
		actors[login] = response.Actor
	}
	request("GET", "/api/v1/tickets", "", "", 401)
	request("GET", "/api/v1/tickets", tokens["alice"], " ", 400)
	request("GET", "/api/v1/tickets?limit=51", tokens["alice"], "", 400)
	request("PUT", "/api/v1/tickets", tokens["alice"], "", 405)
	request("POST", "/api/v1/tickets", tokens["alice"], `{"title":"bad","title":"duplicate","body":"bad"}`, 400)
	var ticket support.Ticket
	if err := json.Unmarshal(request("POST", "/api/v1/tickets", tokens["alice"], `{"title":"synthetic","body":"first"}`, 201), &ticket); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/tickets/" + ticket.ID
	for _, protected := range []string{path, path + "/messages", path + "/notes"} {
		request("GET", protected, "", "", 401)
	}
	request("GET", path, tokens["bob"], "", 404)
	request("GET", path+"/notes", tokens["alice"], "", 403)
	request("GET", path+"/notes", tokens["specialist1"], "", 403)
	request("POST", path+"/claim", tokens["specialist1"], `{"public_revision":1}`, 200)
	request("POST", path+"/notes", tokens["specialist1"], `{"public_revision":2,"body":"private-note-marker"}`, 201)
	public := request("GET", path+"/messages", tokens["alice"], "", 200)
	if bytes.Contains(public, []byte("private-note-marker")) {
		t.Fatal("note leaked")
	}
	request("POST", path+"/messages", tokens["alice"], `{"public_revision":2,"body":"public reply"}`, 201)
	transfer, _ := json.Marshal(map[string]any{"public_revision": 3, "assignee_id": actors["specialist2"].ID})
	request("POST", path+"/transfer", tokens["specialist1"], string(transfer), 200)
	request("GET", path+"/notes", tokens["specialist1"], "", 404)
	request("GET", path+"/notes", tokens["specialist2"], "", 200)
	request("POST", path+"/close", tokens["alice"], `{"public_revision":4}`, 200)
	request("POST", path+"/reopen", tokens["alice"], `{"public_revision":5}`, 200)
	request("DELETE", "/api/v1/sessions/current", tokens["alice"], "", 204)
	request("GET", path, tokens["alice"], "", 401)
	for range 30 {
		request("POST", "/api/v1/tickets", tokens["bob"], `{}`, 400)
	}
	request("POST", "/api/v1/tickets", tokens["bob"], `{}`, 429)
	for range 5 {
		request("POST", "/api/v1/sessions", "", `{"login":"unknown","password":"wrong-synthetic-password"}`, 401)
	}
	request("POST", "/api/v1/sessions", "", `{"login":"UNKNOWN","password":"wrong-synthetic-password"}`, 429)
}
