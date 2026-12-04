package iam

import (
	"context"
	"errors"
	"github.com/cohesian-projects/auth-service/internal/infra"
)

// ProviderAccount comes from a provider adapter after its authorization response is verified.
type ProviderAccount struct {
	Subject       string
	VerifiedEmail string
}

type ProviderVerifier[T any] interface {
	Verify(context.Context, *T) (ProviderAccount, error)
}

type FederatedRegistry[T any] struct {
	Provider infra.ServiceProvider
	Verifier ProviderVerifier[T]
	Store    infra.ProviderStore
}

func (f FederatedRegistry[T]) Execute(ctx context.Context, input *T) (Identity, error) {
	account, err := verifyAccount(ctx, f.Verifier, input)
	if err != nil {
		return Identity{}, err
	}
	email, _ := ParseEmail(account.VerifiedEmail)
	id, err := f.Store.RegisterProvider(ctx, newUser(email), infra.ProviderIdentity{Provider: f.Provider.Name, Subject: account.Subject})
	return Identity{UserID: id}, err
}

type FederatedAuthentication[T any] struct {
	Provider infra.ServiceProvider
	Verifier ProviderVerifier[T]
	Store    infra.ProviderStore
}

func (f FederatedAuthentication[T]) Execute(ctx context.Context, input *T) (Identity, error) {
	account, err := verifyAccount(ctx, f.Verifier, input)
	if err != nil {
		return Identity{}, err
	}
	id, err := f.Store.FindProvider(ctx, infra.ProviderIdentity{Provider: f.Provider.Name, Subject: account.Subject})
	if errors.Is(err, infra.ErrProviderIdentityMissing) {
		return Identity{}, ErrInvalidCredentials
	}
	return Identity{UserID: id}, err
}

func verifyAccount[T any](ctx context.Context, verifier ProviderVerifier[T], input *T) (ProviderAccount, error) {
	if input == nil {
		return ProviderAccount{}, ErrInvalidCredentials
	}
	account, err := verifier.Verify(ctx, input)
	if err != nil {
		return ProviderAccount{}, err
	}
	if len(account.Subject) == 0 || len(account.Subject) > 255 {
		return ProviderAccount{}, ErrInvalidCredentials
	}
	return account, nil
}
