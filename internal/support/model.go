package support

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

type Actor struct {
	ID   string `json:"id"`
	Role string `json:"role"`
}

type Ticket struct {
	ID                 string    `json:"id"`
	AuthorID           string    `json:"author_id"`
	AssigneeID         *string   `json:"assignee_id"`
	State              string    `json:"state"`
	Title              string    `json:"title"`
	CreatedAt          time.Time `json:"created_at"`
	PublicUpdatedAt    time.Time `json:"public_updated_at"`
	PublicRevision     int64     `json:"public_revision"`
	PublicMessageCount int64     `json:"public_message_count"`
}

type PublicMessage struct {
	ID        string    `json:"id"`
	TicketID  string    `json:"ticket_id"`
	AuthorID  string    `json:"author_id"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

// Separate named DTO: never embedded into or serialized through Ticket.
type Note PublicMessage

type Page[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

func NewID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	text := hex.EncodeToString(bytes[:])
	return text[:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:], nil
}
