package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"pugs-support/internal/support"
)

var ErrUnauthenticated = errors.New("unauthenticated")

type Clock interface{ Now() time.Time }
type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now().UTC() }

type User struct {
	Actor        support.Actor
	PasswordHash string
}

type StoredSession struct {
	Actor     support.Actor
	ExpiresAt time.Time
	Revoked   bool
}

type SessionStore interface {
	LookupUser(context.Context, string) (User, bool, error)
	SaveSession(context.Context, []byte, string, time.Time) error
	LookupSession(context.Context, []byte) (StoredSession, bool, error)
	RevokeSession(context.Context, []byte, time.Time) (bool, error)
}

type Sessions struct {
	store  SessionStore
	hasher PasswordHasher
	clock  Clock
}

type SessionResponse struct {
	Token     string        `json:"token"`
	ExpiresAt time.Time     `json:"expires_at"`
	Actor     support.Actor `json:"actor"`
}

func NewSessions(store SessionStore, hasher PasswordHasher, clock Clock) *Sessions {
	return &Sessions{store: store, hasher: hasher, clock: clock}
}

func (s *Sessions) Login(ctx context.Context, login string, password []byte) (SessionResponse, error) {
	login, err := NormalizeLogin(login)
	if err != nil || ValidatePassword(password) != nil {
		return SessionResponse{}, ErrInvalidCredentials
	}
	user, found, err := s.store.LookupUser(ctx, login)
	if err != nil {
		return SessionResponse{}, err
	}
	encoded := ""
	if found {
		encoded = user.PasswordHash
	}
	valid, err := s.hasher.Verify(encoded, password)
	if err != nil {
		return SessionResponse{}, err
	}
	if !found || !valid {
		return SessionResponse{}, ErrUnauthenticated
	}
	if user.Actor.Role != "user" && user.Actor.Role != "specialist" {
		return SessionResponse{}, ErrUnauthenticated
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return SessionResponse{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	hash := sha256.Sum256([]byte(token))
	expires := s.clock.Now().UTC().Add(8 * time.Hour)
	if err := s.store.SaveSession(ctx, hash[:], user.Actor.ID, expires); err != nil {
		return SessionResponse{}, err
	}
	return SessionResponse{Token: token, ExpiresAt: expires, Actor: user.Actor}, nil
}

func tokenHash(token string) ([]byte, error) {
	if len(token) != 43 {
		return nil, ErrUnauthenticated
	}
	bytes, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(bytes) != 32 {
		return nil, ErrUnauthenticated
	}
	hash := sha256.Sum256([]byte(token))
	return hash[:], nil
}

func (s *Sessions) Authenticate(ctx context.Context, token string) (support.Actor, error) {
	hash, err := tokenHash(token)
	if err != nil {
		return support.Actor{}, err
	}
	session, found, err := s.store.LookupSession(ctx, hash)
	if err != nil {
		return support.Actor{}, err
	}
	if !found || session.Revoked || !session.ExpiresAt.After(s.clock.Now()) || (session.Actor.Role != "user" && session.Actor.Role != "specialist") {
		return support.Actor{}, ErrUnauthenticated
	}
	return session.Actor, nil
}

func (s *Sessions) Logout(ctx context.Context, token string) error {
	hash, err := tokenHash(token)
	if err != nil {
		return err
	}
	revoked, err := s.store.RevokeSession(ctx, hash, s.clock.Now())
	if err != nil {
		return err
	}
	if !revoked {
		return ErrUnauthenticated
	}
	return nil
}
