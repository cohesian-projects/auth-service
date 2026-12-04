package jwt

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/token"
)

const (
	jwksTTL         = time.Minute
	refreshInterval = 5 * time.Second
	maxJWKSBytes    = 64 << 10
)

// NewRemoteVerifier uses the configured issuer's public JWKS endpoint.
func NewRemoteVerifier(issuer, audience string) (Verifier, error) {
	origin, err := url.Parse(issuer)
	if err != nil || origin.Hostname() == "" || origin.User != nil || origin.ForceQuery ||
		origin.RawQuery != "" || origin.Fragment != "" || origin.EscapedPath() != "" {
		return Verifier{}, errors.New("issuer must be an origin without a trailing slash")
	}
	loopback := origin.Hostname() == "localhost" || net.ParseIP(origin.Hostname()).IsLoopback()
	if origin.Scheme != "https" && !(origin.Scheme == "http" && loopback) {
		return Verifier{}, errors.New("issuer must use HTTPS outside loopback development")
	}
	if strings.TrimSpace(audience) == "" {
		return Verifier{}, errors.New("token audience is required")
	}
	origin.Path = "/.well-known/jwks.json"
	return Verifier{
		Issuer: issuer, Audience: audience,
		remote: &remoteKeys{url: origin.String(), client: &http.Client{
			Timeout:       3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}},
	}, nil
}

type remoteKeys struct {
	url        string
	client     *http.Client
	mu         sync.Mutex
	keys       map[string]*rsa.PublicKey
	expires    time.Time
	retryAfter time.Time
	failed     bool
	inFlight   chan struct{}
}

func (r *remoteKeys) publicKey(ctx context.Context, id string) (*rsa.PublicKey, error) {
	for {
		r.mu.Lock()
		now := time.Now()
		fresh := now.Before(r.expires)
		if key := r.keys[id]; fresh && key != nil {
			r.mu.Unlock()
			return key, nil
		}
		wait := r.inFlight
		if wait == nil && !now.Before(r.retryAfter) {
			wait = make(chan struct{})
			r.inFlight = wait
			go r.refresh(wait)
		}
		failed := r.failed
		r.mu.Unlock()

		if wait == nil {
			if !fresh && failed {
				return nil, token.ErrKeysUnavailable
			}
			return nil, token.ErrInvalid
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (r *remoteKeys) refresh(done chan struct{}) {
	keys, err := r.fetch(context.Background())
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.retryAfter = now.Add(refreshInterval)
	r.failed = err != nil
	if err == nil {
		r.keys, r.expires = keys, now.Add(jwksTTL)
	}
	r.inFlight = nil
	close(done)
}

func (r *remoteKeys) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return nil, err
	}
	response, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, token.ErrKeysUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxJWKSBytes+1))
	if err != nil || len(body) > maxJWKSBytes {
		return nil, token.ErrKeysUnavailable
	}
	var set struct {
		Keys []JWK `json:"keys"`
	}
	if json.Unmarshal(body, &set) != nil {
		return nil, token.ErrKeysUnavailable
	}
	keys := make(map[string]*rsa.PublicKey)
	for _, entry := range set.Keys {
		if entry.KeyType != "RSA" || entry.Algorithm != "RS256" || entry.Usage != "sig" {
			continue
		}
		if !validKeyID(entry.KeyID) || keys[entry.KeyID] != nil {
			return nil, token.ErrKeysUnavailable
		}
		decoder := base64.RawURLEncoding.Strict()
		modulus, modulusErr := decoder.DecodeString(entry.Modulus)
		exponent, exponentErr := decoder.DecodeString(entry.Exponent)
		if modulusErr != nil || exponentErr != nil || len(modulus) > 2048 || len(exponent) > 4 {
			return nil, token.ErrKeysUnavailable
		}
		n, e := new(big.Int).SetBytes(modulus), new(big.Int).SetBytes(exponent).Int64()
		if n.BitLen() < 2048 || n.Bit(0) != 1 || e < 3 || e > 1<<31-1 || e%2 == 0 {
			return nil, token.ErrKeysUnavailable
		}
		keys[entry.KeyID] = &rsa.PublicKey{N: n, E: int(e)}
	}
	if len(keys) == 0 {
		return nil, token.ErrKeysUnavailable
	}
	return keys, nil
}

func validKeyID(id string) bool {
	return len(id) > 0 && len(id) <= 128
}
