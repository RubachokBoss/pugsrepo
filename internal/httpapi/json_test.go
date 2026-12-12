package httpapi

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"pugs-support/internal/support"
)

func TestStrictJSON(t *testing.T) {
	for _, raw := range []string{
		`null`, `[]`, `{}`, `{"body":null,"public_revision":1}`,
		`{"body":"one","body":"two","public_revision":1}`,
		`{"body":"one","public_revision":1,"role":"specialist"}`,
		`{"Body":"one","public_revision":1}`,
		`{"body":"one","public_revision":"1"}`,
		`{"body":"one","public_revision":1.0}`,
		`{"body":"one","public_revision":1} {}`,
		`{"body":{"a":1,"a":2},"public_revision":1}`,
		"{\"body\":\"\xff\",\"public_revision\":1}",
	} {
		var value appendInput
		if err := decodeObject([]byte(raw), []string{"body", "public_revision"}, &value); !errors.Is(err, support.ErrInvalidInput) {
			t.Fatalf("invalid JSON accepted: %q", raw)
		}
	}
	var value appendInput
	if err := decodeObject([]byte(`{"body":"valid","public_revision":1}`), []string{"body", "public_revision"}, &value); err != nil {
		t.Fatal(err)
	}
}

func TestBodyBoundary(t *testing.T) {
	for _, length := range []int{16384, 16385} {
		base := `{"body":"valid","public_revision":1}`
		request := httptest.NewRequest("POST", "/api/v1/tickets", strings.NewReader(base+strings.Repeat(" ", length-len(base))))
		data, err := readBody(httptest.NewRecorder(), request)
		if length == 16385 {
			if !errors.Is(err, errPayloadTooLarge) {
				t.Fatal("oversize body accepted")
			}
			continue
		}
		if err != nil || len(data) != 16384 {
			t.Fatal("exact boundary rejected")
		}
		var input appendInput
		if err := decodeObject(data, []string{"body", "public_revision"}, &input); err != nil {
			t.Fatal(err)
		}
	}
}

func TestQueryAndMediaTypes(t *testing.T) {
	for _, query := range []string{"?limit=51", "?limit=0", "?limit=20&limit=20", "?unknown=1", "?cursor=", "?token=secret", "?limit=bad", "?limit=20;cursor=x"} {
		if _, err := pageQuery(httptest.NewRequest("GET", "/api/v1/tickets"+query, nil), "tickets", ""); err == nil {
			t.Fatal("invalid query accepted")
		}
	}
	for _, query := range []string{"", "?limit=50"} {
		if _, err := pageQuery(httptest.NewRequest("GET", "/api/v1/tickets"+query, nil), "tickets", ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, media := range []string{"application/json", "application/json; charset=utf-8"} {
		r := httptest.NewRequest("POST", "/api/v1/tickets", nil)
		r.Header.Set("Content-Type", media)
		if jsonMediaType(r) != nil {
			t.Fatal("valid media type rejected")
		}
	}
	for _, media := range []string{"", "text/plain", "application/json; charset=latin1", "application/json; extra=1"} {
		r := httptest.NewRequest("POST", "/api/v1/tickets", nil)
		r.Header.Set("Content-Type", media)
		if jsonMediaType(r) == nil {
			t.Fatal("invalid media accepted")
		}
	}
}

func TestUnicodeTextBounds(t *testing.T) {
	for _, maximum := range []int{200, 4000} {
		if _, err := support.Text(strings.Repeat("界", maximum), maximum); err != nil {
			t.Fatal("Unicode boundary rejected")
		}
		if _, err := support.Text(strings.Repeat("界", maximum+1), maximum); err == nil {
			t.Fatal("Unicode over-bound accepted")
		}
		if _, err := support.Text(" \t\n", maximum); err == nil {
			t.Fatal("empty trimmed text accepted")
		}
	}
}

func TestNoBodyAndUUID(t *testing.T) {
	if noBody(nil) != nil || noBody([]byte(" ")) == nil || noBody([]byte("{}")) == nil {
		t.Fatal("GET/DELETE body guard mismatch")
	}
	for _, id := range []string{"bad", "00000000-0000-4000-8000-00000000000!", "--------0000-4000-8000-000000000001"} {
		if _, err := support.NormalizeID(id); err == nil {
			t.Fatal("invalid UUID accepted")
		}
	}
	if id, err := support.NormalizeID("AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"); err != nil || id != "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" {
		t.Fatal("UUID normalization failed")
	}
}
