package support

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestCursorStrictness(t *testing.T) {
	id := "00000000-0000-4000-8000-000000000001"
	for _, raw := range []string{
		`{"version":1,"version":1,"kind":"messages","ticket_id":"` + id + `","seq":1}`,
		`{"version":1,"kind":"messages","ticket_id":"` + id + `","seq":null}`,
		`{"version":1,"kind":"notes","ticket_id":"` + id + `","seq":1}`,
		`{"version":1,"kind":"messages","ticket_id":"` + id + `","seq":1,"extra":1}`,
		`{"version":1,"kind":"messages","ticket_id":"` + id + `","seq":1} {}`,
	} {
		if _, err := ParsePage(20, base64.RawURLEncoding.EncodeToString([]byte(raw)), "messages", id); err == nil {
			t.Fatal("bad cursor accepted")
		}
	}
	encoded := EncodeCursor(Cursor{Version: 1, Kind: "messages", TicketID: id, Seq: 20})
	page, err := ParsePage(50, encoded, "messages", id)
	if err != nil || page.Boundary.Seq != 20 {
		t.Fatal("valid cursor rejected")
	}
	if _, err := ParsePage(51, encoded, "messages", id); err == nil {
		t.Fatal("limit 51 accepted")
	}
	if _, err := ParsePage(20, strings.Repeat("a", 1025), "messages", id); err == nil {
		t.Fatal("oversized cursor accepted")
	}
	if _, err := ParsePage(20, encoded, "messages", "00000000-0000-4000-8000-000000000002"); err == nil {
		t.Fatal("cross-object cursor accepted")
	}
}
