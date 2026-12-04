// Package authhttp verifies auth-service bearer tokens at an HTTP boundary.
package authhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	accessjwt "github.com/cohesian-projects/auth-service/infrastructure/jwt"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/token"
)

type claimsKey struct{}

// TokenClaims is the result of verifying an access token.
type TokenClaims = token.Claims

// Verifier verifies credentials independently of their HTTP transport.
type Verifier = token.Verifier

// New builds a middleware that fetches public keys from the configured issuer.
func New(issuer, audience string) (func(http.Handler) http.Handler, error) {
	verifier, err := accessjwt.NewRemoteVerifier(issuer, audience)
	if err != nil {
		return nil, err
	}
	return Require(verifier), nil
}

// Require protects a handler and makes verified claims available on the request context.
func Require(verifier Verifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authorization := r.Header.Values("Authorization")
			if len(authorization) != 1 {
				reject(w, token.ErrInvalid)
				return
			}
			parts := strings.Fields(authorization[0])
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				reject(w, token.ErrInvalid)
				return
			}
			claims, err := verifier.Execute(r.Context(), parts[1])
			if err != nil {
				reject(w, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), claimsKey{}, claims)))
		})
	}
}

func Claims(ctx context.Context) (TokenClaims, bool) {
	claims, ok := ctx.Value(claimsKey{}).(token.Claims)
	return claims, ok
}

func reject(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if errors.Is(err, token.ErrKeysUnavailable) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "verification_unavailable"})
		return
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_token"})
}
