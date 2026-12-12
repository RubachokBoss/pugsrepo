package postgres

import "github.com/jackc/pgx/v5/pgxpool"

type Store struct {
	pool  *pgxpool.Pool
	hooks testHooks
}

func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }
