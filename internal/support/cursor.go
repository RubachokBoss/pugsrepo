package support

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

func NormalizeID(id string) (string, error) {
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return "", ErrInvalidInput
	}
	if raw, err := hex.DecodeString(strings.ReplaceAll(id, "-", "")); err != nil || len(raw) != 16 {
		return "", ErrInvalidInput
	}
	return strings.ToLower(id), nil
}

func EncodeCursor(cursor Cursor) string {
	encoded, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(encoded)
}

func ParsePage(limit int, encoded, kind, id string) (PageInput, error) {
	page := PageInput{Limit: limit}
	if encoded != "" {
		if len(encoded) > 1024 {
			return page, ErrInvalidInput
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
		if err != nil || !utf8.Valid(raw) {
			return page, ErrInvalidInput
		}
		// Flat cursor JSON: reject duplicates, null and unknown keys, not just Decode's last-wins behavior.
		tokens := json.NewDecoder(strings.NewReader(string(raw)))
		first, err := tokens.Token()
		if err != nil || first != json.Delim('{') {
			return page, ErrInvalidInput
		}
		seen := map[string]bool{}
		for tokens.More() {
			key, err := tokens.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] {
				return page, ErrInvalidInput
			}
			seen[name] = true
			var value json.RawMessage
			if err := tokens.Decode(&value); err != nil || string(value) == "null" {
				return page, ErrInvalidInput
			}
		}
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.DisallowUnknownFields()
		var cursor Cursor
		if err := decoder.Decode(&cursor); err != nil {
			return page, ErrInvalidInput
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			return page, ErrInvalidInput
		}
		page.Boundary = &cursor
	}
	return page, ValidatePage(page, kind, id)
}

func ValidatePage(page PageInput, kind, id string) error {
	if page.Limit < 1 || page.Limit > 50 {
		return ErrInvalidInput
	}
	if kind != "tickets" && kind != "messages" && kind != "notes" {
		return ErrInvalidInput
	}
	if page.Boundary == nil {
		return nil
	}
	c := page.Boundary
	if c.Version != 1 || c.Kind != kind || c.TicketID != id {
		return ErrInvalidInput
	}
	if kind == "tickets" {
		if c.CreatedAt.IsZero() || c.Seq != 0 {
			return ErrInvalidInput
		}
		if _, err := NormalizeID(c.ID); err != nil {
			return err
		}
	} else if c.Seq < 1 || c.ID != "" || !c.CreatedAt.IsZero() {
		return ErrInvalidInput
	}
	return nil
}
