package postgres

import (
	"context"
	"errors"

	"pugs-support/internal/config"
	"pugs-support/internal/support"

	"github.com/jackc/pgx/v5"
)

const ticketColumns = `id::text,author_id::text,assignee_id::text,state,title,created_at,public_updated_at,public_revision,public_message_count`

func scanTicket(row pgx.Row, ticket *support.Ticket, noteSeq *int64) error {
	values := []any{&ticket.ID, &ticket.AuthorID, &ticket.AssigneeID, &ticket.State, &ticket.Title,
		&ticket.CreatedAt, &ticket.PublicUpdatedAt, &ticket.PublicRevision, &ticket.PublicMessageCount}
	if noteSeq != nil {
		values = append(values, noteSeq)
	}
	return row.Scan(values...)
}

type writer struct {
	ctx       context.Context
	tx        pgx.Tx
	store     *Store
	operation string
}

func (w writer) InsertPublic(message support.PublicMessage, seq int64) error {
	if _, err := w.tx.Exec(w.ctx, `INSERT INTO public_messages(id,ticket_id,author_id,seq,body,created_at) VALUES($1,$2,$3,$4,$5,$6)`,
		message.ID, message.TicketID, message.AuthorID, seq, message.Body, message.CreatedAt); err != nil {
		return err
	}
	return w.store.hooks.reach("after_insert", w.operation)
}

func (w writer) InsertNote(note support.Note, seq int64) error {
	if _, err := w.tx.Exec(w.ctx, `INSERT INTO internal_notes(id,ticket_id,author_id,seq,body,created_at) VALUES($1,$2,$3,$4,$5,$6)`,
		note.ID, note.TicketID, note.AuthorID, seq, note.Body, note.CreatedAt); err != nil {
		return err
	}
	if err := w.store.hooks.reach("after_insert", w.operation); err != nil {
		return err
	}
	_, err := w.tx.Exec(w.ctx, `UPDATE tickets SET next_note_seq=next_note_seq+1 WHERE id=$1`, note.TicketID)
	return err
}

func (w writer) SetPublic(ticket support.Ticket) error {
	_, err := w.tx.Exec(w.ctx, `UPDATE tickets SET assignee_id=$2,state=$3,public_updated_at=$4,public_revision=$5,public_message_count=$6 WHERE id=$1`,
		ticket.ID, ticket.AssigneeID, ticket.State, ticket.PublicUpdatedAt, ticket.PublicRevision, ticket.PublicMessageCount)
	return err
}

func (w writer) FindActor(id string) (support.Actor, error) {
	var actor support.Actor
	err := w.tx.QueryRow(w.ctx, `SELECT id::text,role FROM users WHERE id=$1`, id).Scan(&actor.ID, &actor.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		return support.Actor{}, nil
	}
	return actor, err
}

func (s *Store) Create(ctx context.Context, ticket support.Ticket, message support.PublicMessage) error {
	ctx, cancel := context.WithTimeout(ctx, config.OperationTimeout)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO tickets(id,author_id,assignee_id,state,title,created_at,public_updated_at,public_revision,public_message_count,next_note_seq)
VALUES($1,$2,NULL,'new',$3,$4,$4,1,1,1)`, ticket.ID, ticket.AuthorID, ticket.Title, ticket.CreatedAt)
	if err != nil {
		return err
	}
	if err := (writer{ctx: ctx, tx: tx, store: s, operation: "create"}).InsertPublic(message, 1); err != nil {
		return err
	}
	if err := s.hooks.reach("before_commit", "create"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) WithLockedTicket(ctx context.Context, id, operation string, callback func(*support.LockedTicket, support.WriteStore) error) error {
	ctx, cancel := context.WithTimeout(ctx, config.OperationTimeout)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := s.hooks.reach("before_lock", operation); err != nil {
		return err
	}
	var locked support.LockedTicket
	err = scanTicket(tx.QueryRow(ctx, `SELECT `+ticketColumns+`,next_note_seq FROM tickets WHERE id=$1 FOR UPDATE`, id), &locked.Ticket, &locked.NextNoteSeq)
	if errors.Is(err, pgx.ErrNoRows) {
		return support.ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := s.hooks.reach("after_lock", operation); err != nil {
		return err
	}
	if err := callback(&locked, writer{ctx: ctx, tx: tx, store: s, operation: operation}); err != nil {
		return err
	}
	if err := s.hooks.reach("before_commit", operation); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) readSnapshot(ctx context.Context, id string, callback func(context.Context, support.Ticket, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, config.OperationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var ticket support.Ticket
	if err := s.hooks.reach("before_snapshot", "read"); err != nil {
		return err
	}
	err = scanTicket(tx.QueryRow(ctx, `SELECT `+ticketColumns+` FROM tickets WHERE id=$1`, id), &ticket, nil)
	if errors.Is(err, pgx.ErrNoRows) {
		return support.ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := s.hooks.reach("after_snapshot", "read"); err != nil {
		return err
	}
	if err := callback(ctx, ticket, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
