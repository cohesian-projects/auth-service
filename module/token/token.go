// Package token preserves the original token contract import path.
// New HTTP consumers can use pkg/authhttp directly.
package token

import "github.com/cohesian-projects/auth-service/internal/logic/auth/token"

type Claims = token.Claims
type Issuer = token.Issuer
type Verifier = token.Verifier

var (
	ErrInvalid         = token.ErrInvalid
	ErrKeysUnavailable = token.ErrKeysUnavailable
)
