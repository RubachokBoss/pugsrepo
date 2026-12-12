package support

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"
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
	Create(context.Context, Ticket, PublicMessage) error
	WithLockedTicket(context.Context, string, string, func(*LockedTicket, WriteStore) error) error
	ReadSnapshot(context.Context, string, func(Ticket, ReadStore) error) error
	ListTickets(context.Context, Actor, PageInput) (Page[Ticket], error)
}

type Service struct {
	store Repository
	clock Clock
}

func NewService(store Repository, clock Clock) *Service { return &Service{store: store, clock: clock} }

func Text(value string, maximum int) (string, error) {
	if !utf8.ValidString(value) {
		return "", ErrInvalidInput
	}
	value = strings.TrimSpace(value)
	if length := utf8.RuneCountInString(value); length < 1 || length > maximum {
		return "", ErrInvalidInput
	}
	return value, nil
}

func (s *Service) CreateTicket(ctx context.Context, actor Actor, title, body string) (Ticket, error) {
	title, err := Text(title, 200)
	if err != nil {
		return Ticket{}, err
	}
	body, err = Text(body, 4000)
	if err != nil {
		return Ticket{}, err
	}
	if err := AuthorizeCreate(actor); err != nil {
		return Ticket{}, err
	}
	id, err := NewID()
	if err != nil {
		return Ticket{}, err
	}
	messageID, err := NewID()
	if err != nil {
		return Ticket{}, err
	}
	now := s.clock.Now().UTC().Truncate(time.Microsecond)
	ticket := Ticket{ID: id, AuthorID: actor.ID, State: "new", Title: title,
		CreatedAt: now, PublicUpdatedAt: now, PublicRevision: 1, PublicMessageCount: 1}
	message := PublicMessage{ID: messageID, TicketID: id, AuthorID: actor.ID, Body: body, CreatedAt: now}
	if err := s.store.Create(ctx, ticket, message); err != nil {
		return Ticket{}, err
	}
	return ticket, nil
}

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
