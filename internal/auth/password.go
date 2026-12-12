package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrHashBusy           = errors.New("password hash slots busy")
	ErrPasswordHash       = errors.New("invalid stored password hash")
	loginPattern          = regexp.MustCompile(`^[a-z][a-z0-9._-]{2,31}$`)
)

func NormalizeLogin(login string) (string, error) {
	if !utf8.ValidString(login) {
		return "", ErrInvalidCredentials
	}
	login = strings.TrimSpace(login)
	for _, r := range login {
		if r > 127 {
			return "", ErrInvalidCredentials
		}
	}
	login = strings.ToLower(login)
	if !loginPattern.MatchString(login) {
		return "", ErrInvalidCredentials
	}
	return login, nil
}

func ValidatePassword(password []byte) error {
	length := utf8.RuneCount(password)
	if !utf8.Valid(password) || length < 12 || length > 128 || len(password) > 1024 {
		return ErrInvalidCredentials
	}
	return nil
}

type PasswordHasher interface {
	Hash([]byte) (string, error)
	Verify(string, []byte) (bool, error)
}

type Passwords struct {
	slots  chan struct{}
	dummy  string
	derive func(password, salt []byte) []byte
}

func NewPasswords() (*Passwords, error) {
	p := &Passwords{slots: make(chan struct{}, 2), derive: func(password, salt []byte) []byte {
		return argon2.IDKey(password, salt, 3, 64*1024, 1, 32)
	}}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	// This bootstrap dummy is not an account password and is never persisted.
	encoded, err := p.rawHash(secret)
	if err != nil {
		return nil, err
	}
	p.dummy = encoded
	return p, nil
}

func (p *Passwords) acquire() bool {
	select {
	case p.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (p *Passwords) rawHash(password []byte) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := p.derive(password, salt)
	return "$argon2id$v=19$m=65536,t=3,p=1$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(hash), nil
}

func (p *Passwords) Hash(password []byte) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	if !p.acquire() {
		return "", ErrHashBusy
	}
	defer func() { <-p.slots }()
	return p.rawHash(password)
}

// Verify performs the same KDF path for an unknown account (encoded == "").
// It does not claim constant timing for the whole HTTP/login request.
func (p *Passwords) Verify(encoded string, password []byte) (bool, error) {
	if err := ValidatePassword(password); err != nil {
		return false, err
	}
	if !p.acquire() {
		return false, ErrHashBusy
	}
	defer func() { <-p.slots }()
	unknown := encoded == ""
	if unknown {
		encoded = p.dummy
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" || parts[3] != "m=65536,t=3,p=1" {
		return false, ErrPasswordHash
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil || len(salt) != 16 {
		return false, ErrPasswordHash
	}
	expected, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil || len(expected) != 32 {
		return false, ErrPasswordHash
	}
	actual := p.derive(password, salt)
	return subtle.ConstantTimeCompare(actual, expected) == 1 && !unknown, nil
}
