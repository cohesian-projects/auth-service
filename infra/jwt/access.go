package jwt

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"slices"
	"time"

	"github.com/cohesian-projects/auth-service/module/token"
	jwt "github.com/golang-jwt/jwt/v5"
)

const accessType = "at+jwt"

type JWK struct {
	KeyType   string `json:"kty"`
	Usage     string `json:"use"`
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
}

type KeySet struct{ keys map[string]*rsa.PublicKey }

func NewKeySet(keys ...*rsa.PublicKey) (KeySet, error) {
	set := KeySet{keys: make(map[string]*rsa.PublicKey, len(keys))}
	for _, key := range keys {
		if key == nil || key.N == nil || key.N.BitLen() < 2048 || key.E < 3 || key.E%2 != 1 {
			return KeySet{}, errors.New("expected an RSA public key of at least 2048 bits")
		}
		set.keys[keyID(key)] = &rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E}
	}
	if len(set.keys) == 0 {
		return KeySet{}, errors.New("at least one public key is required")
	}
	return set, nil
}

func (s KeySet) JWKS() []JWK {
	ids := make([]string, 0, len(s.keys))
	for id := range s.keys {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	keys := make([]JWK, 0, len(ids))
	for _, id := range ids {
		key := s.keys[id]
		keys = append(keys, JWK{"RSA", "sig", "RS256", id, encode(key.N.Bytes()), encode(big.NewInt(int64(key.E)).Bytes())})
	}
	return keys
}

type Issuer struct {
	PrivateKey *rsa.PrivateKey
	Issuer     string
	Audience   string
	TTL        time.Duration
}

func (i Issuer) Execute(ctx context.Context, claims token.Claims) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if claims.Subject == "" || i.Issuer == "" || i.Audience == "" || i.TTL < time.Second || i.PrivateKey == nil {
		return "", token.ErrInvalid
	}
	now := time.Now()
	signed := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Subject: claims.Subject, Issuer: i.Issuer, Audience: jwt.ClaimStrings{i.Audience},
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(i.TTL)),
	})
	signed.Header["kid"] = keyID(&i.PrivateKey.PublicKey)
	signed.Header["typ"] = accessType
	return signed.SignedString(i.PrivateKey)
}

type Verifier struct {
	KeySet   KeySet
	remote   *remoteKeys
	Issuer   string
	Audience string
}

func (v Verifier) Execute(ctx context.Context, raw string) (token.Claims, error) {
	if err := ctx.Err(); err != nil {
		return token.Claims{}, err
	}
	if len(raw) > 8192 || v.Issuer == "" || v.Audience == "" {
		return token.Claims{}, token.ErrInvalid
	}
	var claims jwt.RegisteredClaims
	_, err := jwt.ParseWithClaims(raw, &claims, func(candidate *jwt.Token) (any, error) {
		id, _ := candidate.Header["kid"].(string)
		if candidate.Header["typ"] != accessType || !validKeyID(id) {
			return nil, token.ErrInvalid
		}
		if v.remote != nil {
			return v.remote.publicKey(ctx, id)
		}
		if key := v.KeySet.keys[id]; key != nil {
			return key, nil
		}
		return nil, token.ErrInvalid
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(v.Issuer),
		jwt.WithAudience(v.Audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithStrictDecoding())
	if errors.Is(err, token.ErrKeysUnavailable) {
		return token.Claims{}, token.ErrKeysUnavailable
	}
	if err != nil || claims.Subject == "" || claims.IssuedAt == nil || !claims.ExpiresAt.After(claims.IssuedAt.Time) {
		return token.Claims{}, token.ErrInvalid
	}
	return token.Claims{
		Subject: claims.Subject, Issuer: claims.Issuer, Audience: v.Audience,
		IssuedAt: claims.IssuedAt.Time, ExpiresAt: claims.ExpiresAt.Time,
	}, nil
}

func keyID(key *rsa.PublicKey) string {
	digest := sha256.Sum256(x509.MarshalPKCS1PublicKey(key))
	return encode(digest[:])
}

func encode(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }
