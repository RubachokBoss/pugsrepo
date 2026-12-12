package postgres

import (
	"context"
	"errors"
	"time"

	"pugs-support/internal/auth"

	"github.com/jackc/pgx/v5"
)

func (s *Store) LookupUser(ctx context.Context, login string) (auth.User, bool, error) {
	var user auth.User
	err := s.pool.QueryRow(ctx, `SELECT id::text,role,password_hash FROM users WHERE login=$1`, login).Scan(&user.Actor.ID, &user.Actor.Role, &user.PasswordHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.User{}, false, nil
	}
	return user, err == nil, err
}

func (s *Store) SaveSession(ctx context.Context, hash []byte, userID string, expires time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,$3)`, hash, userID, expires)
	return err
}

func (s *Store) LookupSession(ctx context.Context, hash []byte) (auth.StoredSession, bool, error) {
	var session auth.StoredSession
	err := s.pool.QueryRow(ctx, `SELECT u.id::text,u.role,s.expires_at,s.revoked_at IS NOT NULL
FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1`, hash).Scan(&session.Actor.ID, &session.Actor.Role, &session.ExpiresAt, &session.Revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.StoredSession{}, false, nil
	}
	return session, err == nil, err
}

func (s *Store) RevokeSession(ctx context.Context, hash []byte, now time.Time) (bool, error) {
	result, err := s.pool.Exec(ctx, `UPDATE sessions SET revoked_at=$2 WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at>$2`, hash, now)
	return result.RowsAffected() == 1, err
}
