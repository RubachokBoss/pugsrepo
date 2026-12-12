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

func (s *Service) List(ctx context.Context, actor Actor, page PageInput) (Page[Ticket], error) {
	if err := ValidatePage(page, "tickets", ""); err != nil {
		return Page[Ticket]{}, err
	}
	return s.store.ListTickets(ctx, actor, page)
}

func (s *Service) Detail(ctx context.Context, actor Actor, id string) (Ticket, error) {
	var result Ticket
	err := s.store.ReadSnapshot(ctx, id, func(ticket Ticket, _ ReadStore) error {
		if err := Authorize(actor, ticket, "detail", 0); err != nil {
			return err
		}
		result = ticket
		return nil
	})
	return result, err
}

func (s *Service) PublicHistory(ctx context.Context, actor Actor, id string, page PageInput) (Page[PublicMessage], error) {
	if err := ValidatePage(page, "messages", id); err != nil {
		return Page[PublicMessage]{}, err
	}
	var result Page[PublicMessage]
	err := s.store.ReadSnapshot(ctx, id, func(ticket Ticket, reader ReadStore) error {
		if err := Authorize(actor, ticket, "messages", 0); err != nil {
			return err
		}
		var err error
		result, err = reader.PublicHistory(page)
		return err
	})
	return result, err
}
