package jwt

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/token"
)

func TestRemoteVerifierUsesCacheAndRefreshesForRotation(t *testing.T) {
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	oldSet, err := NewKeySet(&oldKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	newSet, err := NewKeySet(&newKey.PublicKey, &oldKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int64
	var published atomic.Pointer[KeySet]
	published.Store(&oldSet)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		set := published.Load()
		if set == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string][]JWK{"keys": set.JWKS()})
	}))
	defer server.Close()

	verifier, err := NewRemoteVerifier(server.URL, "booking")
	if err != nil {
		t.Fatal(err)
	}
	issue := func(key *rsa.PrivateKey) string {
		t.Helper()
		issuer := Issuer{PrivateKey: key, Issuer: server.URL, Audience: "booking", TTL: time.Minute}
		raw, err := issuer.Execute(t.Context(), token.Claims{Subject: "local-user"})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before, after := issue(oldKey), issue(newKey)
	verify := func(raw string) {
		t.Helper()
		claims, err := verifier.Execute(t.Context(), raw)
		if err != nil || claims.Subject != "local-user" {
			t.Fatalf("verification failed: %+v, %v", claims, err)
		}
	}

	verify(before)
	verify(before)
	if hits.Load() != 1 {
		t.Fatalf("expected one fetch, got %d", hits.Load())
	}
	published.Store(&newSet)
	verifier.remote.mu.Lock()
	verifier.remote.retryAfter = time.Time{}
	verifier.remote.mu.Unlock()
	verify(after)
	verify(before)
	if hits.Load() != 2 {
		t.Fatalf("rotation should fetch once, got %d total fetches", hits.Load())
	}

	published.Store(nil)
	verify(before)
	verifier.remote.mu.Lock()
	verifier.remote.expires, verifier.remote.retryAfter = time.Time{}, time.Time{}
	verifier.remote.mu.Unlock()
	if _, err := verifier.Execute(t.Context(), after); !errors.Is(err, token.ErrKeysUnavailable) {
		t.Fatalf("expired cache with unavailable JWKS returned %v", err)
	}
}
