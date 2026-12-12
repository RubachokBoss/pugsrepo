package support

import "context"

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
