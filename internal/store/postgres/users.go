package postgres

import (
	"context"
	"errors"
	"strings"

	"pugs-support/internal/auth"
	"pugs-support/internal/support"
)

func (s *Store) CreateUser(ctx context.Context, login, role, passwordHash string) (support.Actor, error) {
	normalized, err := auth.NormalizeLogin(login)
	if err != nil || normalized != login || (role != "user" && role != "specialist") || !strings.HasPrefix(passwordHash, "$argon2id$v=19$m=65536,t=3,p=1$") {
		return support.Actor{}, errors.New("invalid account configuration")
	}
	id, err := support.NewID()
	if err != nil {
		return support.Actor{}, err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO users(id,login,role,password_hash) VALUES($1,$2,$3,$4)`, id, login, role, passwordHash)
	return support.Actor{ID: id, Role: role}, err
}
