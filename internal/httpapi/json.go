package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"pugs-support/internal/support"
)

const maxBody = 16384

var errPayloadTooLarge = errors.New("payload too large")

func noBody(data []byte) error {
	if len(data) != 0 {
		return support.ErrInvalidInput
	}
	return nil
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	data, err := io.ReadAll(r.Body)
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		return nil, errPayloadTooLarge
	}
	if err != nil {
		return nil, support.ErrInvalidInput
	}
	return data, nil
}

func jsonMediaType(r *http.Request) error {
	if len(r.Header.Values("Content-Type")) != 1 {
		return support.ErrInvalidInput
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return support.ErrInvalidInput
	}
	for key, value := range params {
		if key != "charset" || !strings.EqualFold(value, "utf-8") {
			return support.ErrInvalidInput
		}
	}
	return nil
}

// walkJSON detects duplicate keys at every object depth before typed decoding.
func walkJSON(decoder *json.Decoder, depth int) error {
	if depth > 64 {
		return support.ErrInvalidInput
	}
	token, err := decoder.Token()
	if err != nil {
		return support.ErrInvalidInput
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] {
				return support.ErrInvalidInput
			}
			seen[name] = true
			if err := walkJSON(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return support.ErrInvalidInput
		}
	case json.Delim('['):
		for decoder.More() {
			if err := walkJSON(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return support.ErrInvalidInput
		}
	case json.Delim('}'), json.Delim(']'):
		return support.ErrInvalidInput
	}
	return nil
}

func decodeObject(data []byte, required []string, out any) error {
	if !utf8.Valid(data) {
		return support.ErrInvalidInput
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := walkJSON(decoder, 0); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return support.ErrInvalidInput
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil || fields == nil || len(fields) != len(required) {
		return support.ErrInvalidInput
	}
	for _, key := range required {
		value, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return support.ErrInvalidInput
		}
	}
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return support.ErrInvalidInput
	}
	return nil
}

func queryValues(r *http.Request, allowed ...string) (url.Values, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, support.ErrInvalidInput
	}
	known := map[string]bool{}
	for _, key := range allowed {
		known[key] = true
	}
	for key, items := range values {
		if !known[key] || len(items) != 1 {
			return nil, support.ErrInvalidInput
		}
	}
	return values, nil
}

func pageQuery(r *http.Request, kind, id string) (support.PageInput, error) {
	values, err := queryValues(r, "limit", "cursor")
	if err != nil {
		return support.PageInput{}, err
	}
	limit := 20
	if raw, ok := values["limit"]; ok {
		limit, err = strconv.Atoi(raw[0])
		if err != nil {
			return support.PageInput{}, support.ErrInvalidInput
		}
	}
	if raw, ok := values["cursor"]; ok && raw[0] == "" {
		return support.PageInput{}, support.ErrInvalidInput
	}
	return support.ParsePage(limit, values.Get("cursor"), kind, id)
}

type createInput struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}
type appendInput struct {
	Body     string `json:"body"`
	Revision int64  `json:"public_revision"`
}
type revisionInput struct {
	Revision int64 `json:"public_revision"`
}
type transferInput struct {
	Revision   int64  `json:"public_revision"`
	AssigneeID string `json:"assignee_id"`
}
type loginInput struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}
