package support

import (
	"context"
	"time"
)

type Clock interface{ Now() time.Time }

type Cursor struct {
	Version   int       `json:"version"`
	Kind      string    `json:"kind"`
	TicketID  string    `json:"ticket_id,omitempty"`
	Seq       int64     `json:"seq,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
	ID        string    `json:"id,omitempty"`
}

type PageInput struct {
	Limit    int
	Boundary *Cursor
}

type LockedTicket struct {
	Ticket      Ticket
	NextNoteSeq int64
}

type WriteStore interface {
	InsertPublic(PublicMessage, int64) error
	InsertNote(Note, int64) error
	SetPublic(Ticket) error
	FindActor(string) (Actor, error)
}

type ReadStore interface {
	PublicHistory(PageInput) (Page[PublicMessage], error)
	NoteHistory(PageInput) (Page[Note], error)
}

type Repository interface {
	ReadSnapshot(context.Context, string, func(Ticket, ReadStore) error) error
	ListTickets(context.Context, Actor, PageInput) (Page[Ticket], error)
}

type Service struct {
	store Repository
	clock Clock
}

func NewService(store Repository, clock Clock) *Service { return &Service{store: store, clock: clock} }
