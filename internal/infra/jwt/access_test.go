package jwt

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/token"
	jwt "github.com/golang-jwt/jwt/v5"
)

func TestVerifyWithRetainedPublicKey(t *testing.T) {
	previous, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	active, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := NewKeySet(&active.PublicKey, &previous.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer := Issuer{PrivateKey: previous, Issuer: "https://auth.example.test", Audience: "booking", TTL: time.Minute}
	verifier := Verifier{KeySet: keys, Issuer: issuer.Issuer, Audience: issuer.Audience}
	raw, err := issuer.Execute(t.Context(), token.Claims{Subject: "local-user"})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := verifier.Execute(t.Context(), raw)
	if err != nil || claims.Subject != "local-user" {
		t.Fatalf("unexpected claims %+v, %v", claims, err)
	}
	verifier.Audience = "another-service"
	if _, err := verifier.Execute(t.Context(), raw); !errors.Is(err, token.ErrInvalid) {
		t.Fatalf("wrong audience returned %v", err)
	}
	verifier.Audience = "booking"
	past := time.Now().Add(-time.Hour)
	expired := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Subject: "local-user", Issuer: issuer.Issuer, Audience: jwt.ClaimStrings{issuer.Audience},
		IssuedAt: jwt.NewNumericDate(past), ExpiresAt: jwt.NewNumericDate(past.Add(time.Minute)),
	})
	expired.Header["kid"], expired.Header["typ"] = keyID(&previous.PublicKey), accessType
	raw, err = expired.SignedString(previous)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Execute(t.Context(), raw); !errors.Is(err, token.ErrInvalid) {
		t.Fatalf("expired token returned %v", err)
	}
}
