package iam

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"github.com/cohesian-projects/auth-service/internal/infra"

	"golang.org/x/crypto/argon2"
)

const (
	saltSize         = 16
	hashSize         = 32
	minPassword      = 15
	maxPasswordBytes = 1024
)

type LocalInput struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type LocalRegistry struct{ Store infra.LocalStore }

func (l LocalRegistry) Execute(ctx context.Context, input *LocalInput) (Identity, error) {
	if input == nil || len([]rune(input.Password)) < minPassword || len(input.Password) > maxPasswordBytes {
		return Identity{}, ErrInvalidInput
	}
	email, err := ParseEmail(input.Email)
	if err != nil {
		return Identity{}, err
	}
	user := newUser(email)
	salt := make([]byte, saltSize)
	rand.Read(salt)
	credential := infra.Credential{Email: email, PasswordHash: append(salt, derive(input.Password, salt)...)}
	if err := l.Store.CreateLocal(ctx, user, credential); err != nil {
		if errors.Is(err, infra.ErrCredentialConflict) {
			return Identity{}, ErrAlreadyRegistered
		}
		return Identity{}, err
	}
	return Identity{UserID: user.ID}, nil
}

type LocalAuthentication struct{ Store infra.LocalStore }

func (l LocalAuthentication) Execute(ctx context.Context, input *LocalInput) (Identity, error) {
	if input == nil || len(input.Password) == 0 || len(input.Password) > maxPasswordBytes {
		return Identity{}, ErrInvalidCredentials
	}
	email, err := ParseEmail(input.Email)
	if err != nil {
		return Identity{}, ErrInvalidCredentials
	}
	user, credential, err := l.Store.FindLocal(ctx, email)
	if err != nil {
		return Identity{}, err
	}
	hash := credential.PasswordHash
	hasHash := len(hash) == saltSize+hashSize
	if !hasHash {
		// Run the same hash for an unknown account.
		hash = make([]byte, saltSize+hashSize)
	}
	match := subtle.ConstantTimeCompare(derive(input.Password, hash[:saltSize]), hash[saltSize:])
	if match != 1 || !hasHash || user.ID == "" {
		return Identity{}, ErrInvalidCredentials
	}
	if user.EmailConfirmedAt == nil {
		return Identity{}, ErrEmailUnconfirmed
	}
	return Identity{UserID: user.ID}, nil
}

func derive(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, hashSize)
}
