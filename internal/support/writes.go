package support

import (
	"context"
	"math"
	"time"
)

func (s *Service) AppendPublic(ctx context.Context, actor Actor, id string, revision int64, body string) (PublicMessage, error) {
	message, err := s.append(ctx, actor, id, revision, body, false)
	return message, err
}

func (s *Service) Claim(ctx context.Context, actor Actor, id string, revision int64) (Ticket, error) {
	return s.transition(ctx, actor, id, revision, "claim", "")
}

func (s *Service) Close(ctx context.Context, actor Actor, id string, revision int64) (Ticket, error) {
	return s.transition(ctx, actor, id, revision, "close", "")
}

func (s *Service) Reopen(ctx context.Context, actor Actor, id string, revision int64) (Ticket, error) {
	return s.transition(ctx, actor, id, revision, "reopen", "")
}

func (s *Service) Transfer(ctx context.Context, actor Actor, id string, revision int64, target string) (Ticket, error) {
	target, err := NormalizeID(target)
	if err != nil {
		return Ticket{}, err
	}
	return s.transition(ctx, actor, id, revision, "transfer", target)
}

func (s *Service) transition(ctx context.Context, actor Actor, id string, revision int64, operation, targetID string) (Ticket, error) {
	if revision < 1 {
		return Ticket{}, ErrInvalidInput
	}
	var result Ticket
	err := s.store.WithLockedTicket(ctx, id, operation, func(locked *LockedTicket, writer WriteStore) error {
		ticket := locked.Ticket
		if err := Authorize(actor, ticket, operation, revision); err != nil {
			return err
		}
		if ticket.PublicRevision == math.MaxInt64 {
			return ErrConflict
		}
		switch operation {
		case "claim":
			assignee := actor.ID
			ticket.AssigneeID = &assignee
			ticket.State = "in_progress"
		case "transfer":
			target, err := writer.FindActor(targetID)
			if err != nil {
				return err
			}
			if err := ValidateTransfer(actor, target); err != nil {
				return err
			}
			assignee := target.ID
			ticket.AssigneeID = &assignee
		case "close":
			ticket.State = "closed"
		case "reopen":
			ticket.State = "new"
			if ticket.AssigneeID != nil {
				ticket.State = "in_progress"
			}
		default:
			return ErrForbidden
		}
		ticket.PublicRevision++
		ticket.PublicUpdatedAt = s.clock.Now().UTC().Truncate(time.Microsecond)
		if err := writer.SetPublic(ticket); err != nil {
			return err
		}
		result = ticket
		return nil
	})
	if err != nil {
		return Ticket{}, err
	}
	return result, nil
}

func (s *Service) AppendNote(ctx context.Context, actor Actor, id string, revision int64, body string) (Note, error) {
	message, err := s.append(ctx, actor, id, revision, body, true)
	return Note(message), err
}

func (s *Service) append(ctx context.Context, actor Actor, id string, revision int64, body string, internal bool) (PublicMessage, error) {
	body, err := Text(body, 4000)
	if err != nil {
		return PublicMessage{}, err
	}
	if revision < 1 {
		return PublicMessage{}, ErrInvalidInput
	}
	var result PublicMessage
	operation := "append_public"
	if internal {
		operation = "append_note"
	}
	err = s.store.WithLockedTicket(ctx, id, operation, func(locked *LockedTicket, writer WriteStore) error {
		ticket := locked.Ticket
		if err := Authorize(actor, ticket, operation, revision); err != nil {
			return err
		}
		messageID, err := NewID()
		if err != nil {
			return err
		}
		result = PublicMessage{ID: messageID, TicketID: id, AuthorID: actor.ID, Body: body, CreatedAt: s.clock.Now().UTC().Truncate(time.Microsecond)}
		if internal {
			if locked.NextNoteSeq == math.MaxInt64 {
				return ErrConflict
			}
			return writer.InsertNote(Note(result), locked.NextNoteSeq)
		}
		if ticket.PublicRevision == math.MaxInt64 || ticket.PublicMessageCount == math.MaxInt64 {
			return ErrConflict
		}
		if err := writer.InsertPublic(result, ticket.PublicMessageCount+1); err != nil {
			return err
		}
		ticket.PublicMessageCount++
		ticket.PublicRevision++
		ticket.PublicUpdatedAt = result.CreatedAt
		return writer.SetPublic(ticket)
	})
	if err != nil {
		return PublicMessage{}, err
	}
	return result, nil
}

func (s *Service) NoteHistory(ctx context.Context, actor Actor, id string, page PageInput) (Page[Note], error) {
	if err := ValidatePage(page, "notes", id); err != nil {
		return Page[Note]{}, err
	}
	var result Page[Note]
	err := s.store.ReadSnapshot(ctx, id, func(ticket Ticket, reader ReadStore) error {
		if err := Authorize(actor, ticket, "notes", 0); err != nil {
			return err
		}
		var err error
		result, err = reader.NoteHistory(page)
		return err
	})
	return result, err
}
