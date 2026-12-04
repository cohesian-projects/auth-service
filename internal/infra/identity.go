// Package infra defines the data models and persistence ports used by Auth.
package infra

import (
	"context"
	"errors"
	"time"
)

var (
	ErrCredentialConflict      = errors.New("credential already exists")
	ErrProviderIdentityMissing = errors.New("provider identity missing")
	ErrConfirmationExpired     = errors.New("confirmation missing, expired, or consumed")
	ErrFlowUnavailable         = errors.New("browser flow missing, expired, or consumed")
)

type User struct {
	ID               string
	Email            string
	EmailConfirmedAt *time.Time
}

type Credential struct {
	Email        string
	PasswordHash []byte
}

type Provider string

const (
	Google   Provider = "google"
	Facebook Provider = "facebook"
	Apple    Provider = "apple"
)

type ServiceProvider struct{ Name Provider }

type ProviderIdentity struct {
	Provider Provider
	Subject  string
}

type LocalStore interface {
	CreateLocal(context.Context, User, Credential) error
	FindLocal(context.Context, string) (User, Credential, error)
}

type ProviderStore interface {
	RegisterProvider(context.Context, User, ProviderIdentity) (string, error)
	FindProvider(context.Context, ProviderIdentity) (string, error)
}

type ConfirmationCode struct {
	UserID string
	Digest [32]byte
}

type ConfirmationStore interface {
	PrepareConfirmation(context.Context, string, [32]byte, time.Time, time.Time) (string, error)
	DiscardConfirmation(context.Context, ConfirmationCode) error
	ConfirmEmail(context.Context, ConfirmationCode, time.Time) error
}

type Operation string

const (
	Register     Operation = "register"
	Authenticate Operation = "authenticate"
)

type Flow struct {
	Provider  Provider
	Operation Operation
	Nonce     string
	PKCE      string
}

type FlowStore interface {
	SaveFlow(context.Context, Flow, [32]byte, [32]byte, time.Time, time.Time) error
	ConsumeFlow(context.Context, Provider, [32]byte, [32]byte, time.Time) (Flow, error)
}
