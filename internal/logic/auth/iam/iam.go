// Package iam implements local and federated identity registration, authentication,
// email confirmation, and browser OAuth flow state.
package iam

import (
	"context"
	"net/mail"
	"strings"

	"github.com/cohesian-projects/auth-service/internal/logic/auth"
	"github.com/cohesian-tools/typy/errlay"
)

const ErrorLayer = "iam"

const (
	CodeInvalidInput uint8 = iota + 1
	CodeAlreadyRegistered
	CodeInvalidCredentials
	CodeEmailUnconfirmed
	CodeInvalidConfirmation
	CodeProviderUnavailable
)

var (
	ErrInvalidInput        = errlay.New(ErrorLayer, CodeInvalidInput, "invalid input", nil)
	ErrAlreadyRegistered   = errlay.New(ErrorLayer, CodeAlreadyRegistered, "already registered", nil)
	ErrInvalidCredentials  = errlay.New(ErrorLayer, CodeInvalidCredentials, "invalid credentials", nil)
	ErrEmailUnconfirmed    = errlay.New(ErrorLayer, CodeEmailUnconfirmed, "email unconfirmed", nil)
	ErrInvalidConfirmation = errlay.New(ErrorLayer, CodeInvalidConfirmation, "confirmation code is invalid or expired", nil)
	ErrProviderUnavailable = errlay.New(ErrorLayer, CodeProviderUnavailable, "identity provider unavailable", nil)
)

type Identity struct {
	UserID string `json:"user_id"`
}

type IAM[T any] interface {
	Execute(context.Context, *T) (Identity, error)
}

type Registry[T any] struct{ Strategy IAM[T] }

func (r Registry[T]) Execute(ctx context.Context, input *T) (Identity, error) {
	return r.Strategy.Execute(ctx, input)
}

type Authentication[T any] struct{ Strategy IAM[T] }

func (a Authentication[T]) Execute(ctx context.Context, input *T) (Identity, error) {
	return a.Strategy.Execute(ctx, input)
}

func ParseEmail(raw string) (string, error) {
	email := strings.TrimSpace(raw)
	if len(email) == 0 || len(email) > 254 {
		return "", ErrInvalidInput
	}
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || address.Name != "" {
		return "", ErrInvalidInput
	}
	return strings.ToLower(email), nil
}

func ParseUserID(id string) (string, error) {
	parsed, err := auth.ParseUserID(id)
	if err != nil {
		return "", ErrInvalidInput
	}
	return parsed, nil
}

func newUser(email string) User {
	return User{ID: auth.NewUserID(), Email: email}
}
