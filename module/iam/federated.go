package iam

import "context"

// ProviderAccount comes from a provider adapter after its authorization response is verified.
type ProviderAccount struct {
	Subject       string
	VerifiedEmail string
}

type ProviderVerifier[T any] interface {
	Verify(context.Context, *T) (ProviderAccount, error)
}

type ProviderStore interface {
	RegisterProvider(context.Context, User, ProviderIdentity) (Identity, error)
	FindProvider(context.Context, ProviderIdentity) (Identity, error)
}

type FederatedRegistry[T any] struct {
	Provider ServiceProvider
	Verifier ProviderVerifier[T]
	Store    ProviderStore
}

func (f FederatedRegistry[T]) Execute(ctx context.Context, input *T) (Identity, error) {
	account, err := verifyAccount(ctx, f.Verifier, input)
	if err != nil {
		return Identity{}, err
	}
	email, _ := ParseEmail(account.VerifiedEmail)
	return f.Store.RegisterProvider(ctx, newUser(email), ProviderIdentity{Provider: f.Provider.Name, Subject: account.Subject})
}

type FederatedAuthentication[T any] struct {
	Provider ServiceProvider
	Verifier ProviderVerifier[T]
	Store    ProviderStore
}

func (f FederatedAuthentication[T]) Execute(ctx context.Context, input *T) (Identity, error) {
	account, err := verifyAccount(ctx, f.Verifier, input)
	if err != nil {
		return Identity{}, err
	}
	return f.Store.FindProvider(ctx, ProviderIdentity{Provider: f.Provider.Name, Subject: account.Subject})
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
