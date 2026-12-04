// Package auth defines shared identity primitives used across Auth logic packages.
package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
)

var ErrInvalidUserID = errors.New("invalid user id")

// NewUserID generates a 128-bit random URL-safe user identifier.
func NewUserID() string {
	return RandomCode(16)
}

// ParseUserID validates a canonical 128-bit base64url user identifier.
func ParseUserID(id string) (string, error) {
	value, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(value) != 16 {
		return "", ErrInvalidUserID
	}
	if base64.RawURLEncoding.EncodeToString(value) != id {
		return "", ErrInvalidUserID
	}
	return id, nil
}

// RandomCode returns a base64url-encoded string of size random bytes.
func RandomCode(size int) string {
	bytes := make([]byte, size)
	rand.Read(bytes)
	return base64.RawURLEncoding.EncodeToString(bytes)
}
