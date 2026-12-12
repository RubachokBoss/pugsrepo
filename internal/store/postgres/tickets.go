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
