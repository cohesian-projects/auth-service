package oauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func verifyIDToken(ctx context.Context, verifier *oidc.IDTokenVerifier, raw, nonce, clientID string) (iam.ProviderAccount, error) {
	if raw == "" || nonce == "" {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	identity, err := verifier.Verify(ctx, raw)
	if err != nil || len(identity.Audience) != 1 || subtle.ConstantTimeCompare([]byte(identity.Nonce), []byte(nonce)) != 1 {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	var claims struct {
		AuthorizedParty string          `json:"azp"`
		Email           string          `json:"email"`
		EmailVerified   json.RawMessage `json:"email_verified"`
	}
	if err := identity.Claims(&claims); err != nil || (claims.AuthorizedParty != "" && claims.AuthorizedParty != clientID) {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	account := iam.ProviderAccount{Subject: identity.Subject}
	if string(claims.EmailVerified) == "true" || string(claims.EmailVerified) == `"true"` {
		account.VerifiedEmail = claims.Email
	}
	return account, nil
}

func exchangeError(err error) error {
	var response *oauth2.RetrieveError
	if errors.As(err, &response) && (response.ErrorCode == "invalid_grant" || response.ErrorCode == "access_denied") {
		return iam.ErrInvalidCredentials
	}
	return iam.ErrProviderUnavailable
}

// Use bounded provider requests without forwarding credentials across redirects.
func HTTPClient() *http.Client {
	return &http.Client{Timeout: providerTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func tokenFrom(response *oauth2.Token) string {
	raw, _ := response.Extra("id_token").(string)
	return strings.TrimSpace(raw)
}
