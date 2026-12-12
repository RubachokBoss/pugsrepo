package postgres

import (
	"context"

	"pugs-support/internal/config"
	"pugs-support/internal/support"

	"github.com/jackc/pgx/v5"
)

type reader struct {
	ctx      context.Context
	tx       pgx.Tx
	ticketID string
}

func (s *Store) ReadSnapshot(ctx context.Context, id string, callback func(support.Ticket, support.ReadStore) error) error {
	return s.readSnapshot(ctx, id, func(ctx context.Context, ticket support.Ticket, tx pgx.Tx) error {
		return callback(ticket, reader{ctx: ctx, tx: tx, ticketID: id})
	})
}

func (s *Store) ListTickets(ctx context.Context, actor support.Actor, page support.PageInput) (support.Page[support.Ticket], error) {
	ctx, cancel := context.WithTimeout(ctx, config.OperationTimeout)
	defer cancel()
	result := support.Page[support.Ticket]{Items: []support.Ticket{}}
	var timestamp, id any
	if page.Boundary != nil {
		timestamp = page.Boundary.CreatedAt
		id = page.Boundary.ID
	}
	rows, err := s.pool.Query(ctx, `SELECT `+ticketColumns+` FROM tickets
WHERE (($2='user' AND author_id=$1) OR ($2='specialist' AND
 ((state='new' AND assignee_id IS NULL) OR (state IN ('in_progress','closed') AND assignee_id=$1))))
AND ($3::timestamptz IS NULL OR (created_at,id)<($3,$4::uuid)) ORDER BY created_at DESC,id DESC LIMIT $5`, actor.ID, actor.Role, timestamp, id, page.Limit+1)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var ticket support.Ticket
		if err := scanTicket(rows, &ticket, nil); err != nil {
			return result, err
		}
		result.Items = append(result.Items, ticket)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	if len(result.Items) > page.Limit {
		result.Items = result.Items[:page.Limit]
		last := result.Items[len(result.Items)-1]
		cursor := support.EncodeCursor(support.Cursor{Version: 1, Kind: "tickets", CreatedAt: last.CreatedAt, ID: last.ID})
		result.NextCursor = &cursor
	}
	return result, nil
}

func (r reader) history(page support.PageInput, internal bool) ([]support.PublicMessage, *string, error) {
	// Identifiers below are constants selected by trusted code, never caller input.
	query := `SELECT id::text,ticket_id::text,author_id::text,body,created_at,seq FROM public_messages WHERE ticket_id=$1 AND seq>$2 ORDER BY seq LIMIT $3`
	kind := "messages"
	if internal {
		query = `SELECT id::text,ticket_id::text,author_id::text,body,created_at,seq FROM internal_notes WHERE ticket_id=$1 AND seq>$2 ORDER BY seq LIMIT $3`
		kind = "notes"
	}
	var boundary int64
	if page.Boundary != nil {
		boundary = page.Boundary.Seq
	}
	rows, err := r.tx.Query(r.ctx, query, r.ticketID, boundary, page.Limit+1)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	items := []support.PublicMessage{}
	seqs := []int64{}
	for rows.Next() {
		var message support.PublicMessage
		var seq int64
		if err := rows.Scan(&message.ID, &message.TicketID, &message.AuthorID, &message.Body, &message.CreatedAt, &seq); err != nil {
			return nil, nil, err
		}
		items = append(items, message)
		seqs = append(seqs, seq)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var next *string
	if len(items) > page.Limit {
		items = items[:page.Limit]
		cursor := support.EncodeCursor(support.Cursor{Version: 1, Kind: kind, TicketID: r.ticketID, Seq: seqs[page.Limit-1]})
		next = &cursor
	}
	return items, next, nil
}

func (r reader) PublicHistory(page support.PageInput) (support.Page[support.PublicMessage], error) {
	items, next, err := r.history(page, false)
	return support.Page[support.PublicMessage]{Items: items, NextCursor: next}, err
}

func (r reader) NoteHistory(page support.PageInput) (support.Page[support.Note], error) {
	items, next, err := r.history(page, true)
	notes := make([]support.Note, len(items))
	for i, item := range items {
		notes[i] = support.Note(item)
	}
	return support.Page[support.Note]{Items: notes, NextCursor: next}, err
}
