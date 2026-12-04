// Package token issues and verifies service access tokens independently of IAM.
package token

import (
	"context"
	"errors"
	"time"
)

var (
	ErrInvalid         = errors.New("invalid access token")
	ErrKeysUnavailable = errors.New("verification keys unavailable")
)

type Claims struct {
	Subject   string
	Issuer    string
	Audience  string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

type Issuer interface {
	Execute(context.Context, Claims) (string, error)
}

type Verifier interface {
	Execute(context.Context, string) (Claims, error)
}

type JWK struct {
	KeyType   string `json:"kty"`
	Usage     string `json:"use"`
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
}
