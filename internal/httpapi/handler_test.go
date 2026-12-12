package httpapi

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func checkHealth(client *http.Client, url, method string, body io.Reader) (http.Header, error) {
	request, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.Header.Get("X-Content-Type-Options") != "nosniff" {
		return nil, fmt.Errorf("missing nosniff header")
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status = %d, want 200", response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return nil, fmt.Errorf("unexpected Content-Type: %q", response.Header.Get("Content-Type"))
	}
	if method == http.MethodHead {
		body, err := io.ReadAll(response.Body)
		if err != nil || len(body) != 0 {
			return nil, fmt.Errorf("HEAD body = %q, error = %v", body, err)
		}
		return response.Header, nil
	}
	decoder := json.NewDecoder(response.Body)
	var payload map[string]any
	if err := decoder.Decode(&payload); err != nil {
		return nil, err
	}
	if len(payload) != 1 || payload["status"] != "ok" {
		return nil, fmt.Errorf("unexpected payload: %v", payload)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("expected end of JSON, got %v", err)
	}
	return response.Header, nil
}

func TestHealthContract(t *testing.T) {
	server := httptest.NewServer(NewHandler())
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 3 * time.Second

	getHeaders, err := checkHealth(client, server.URL+"/healthz", http.MethodGet, nil)
	if err != nil {
		t.Fatal(err)
	}
	headHeaders, err := checkHealth(client, server.URL+"/healthz", http.MethodHead, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"Content-Type", "Content-Length"} {
		if getHeaders.Get(key) != headHeaders.Get(key) {
			t.Errorf("GET/HEAD %s differ: %q / %q", key, getHeaders.Get(key), headHeaders.Get(key))
		}
	}
	for i := 0; i < 3; i++ {
		// Invalid JSON is intentionally ignored rather than interpreted as input.
		if _, err := checkHealth(client, server.URL+"/healthz?role=admin&status=bad", http.MethodGet, strings.NewReader("not JSON")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRouting(t *testing.T) {
	server := httptest.NewServer(NewHandler())
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 3 * time.Second
	for _, tc := range []struct {
		method string
		path   string
		status int
	}{
		{http.MethodGet, "/", 404},
		{http.MethodGet, "/tickets", 404},
		{http.MethodGet, "/healthz/", 404},
		{http.MethodGet, "/healthz/extra", 404},
		{http.MethodGet, "//healthz", 404},
		{http.MethodGet, "/other/../healthz", 404},
		{http.MethodPost, "/tickets", 404},
		{http.MethodPost, "/healthz", 405},
		{http.MethodPut, "/healthz", 405},
		{http.MethodDelete, "/healthz", 405},
		{http.MethodPatch, "/healthz", 405},
		{http.MethodOptions, "/healthz", 405},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			request, err := http.NewRequest(tc.method, server.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != tc.status {
				t.Errorf("status = %d, want %d", response.StatusCode, tc.status)
			}
		})
	}
}

func TestParallelHealth(t *testing.T) {
	server := httptest.NewServer(NewHandler())
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 3 * time.Second
	errors := make(chan error, 32)
	for i := 0; i < cap(errors); i++ {
		go func() {
			_, err := checkHealth(client, server.URL+"/healthz", http.MethodGet, nil)
			errors <- err
		}()
	}
	for i := 0; i < cap(errors); i++ {
		if err := <-errors; err != nil {
			t.Error(err)
		}
	}
}
