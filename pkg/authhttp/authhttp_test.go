package authhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/token"
	"github.com/cohesian-projects/auth-service/pkg/authhttp"
)

type stubVerifier struct {
	claims token.Claims
	err    error
}

func (s stubVerifier) Execute(_ context.Context, _ string) (token.Claims, error) {
	return s.claims, s.err
}

func TestRequireMiddlewareAndClaims(t *testing.T) {
	expected := token.Claims{
		Subject:   "user-123",
		Issuer:    "https://auth.example.test",
		Audience:  "booking-api",
		IssuedAt:  time.Now(),
		ExpiresAt: time.Now().Add(time.Minute),
	}
	var got authhttp.TokenClaims
	var ok bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok = authhttp.Claims(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	handler := authhttp.Require(stubVerifier{claims: expected})(next)

	t.Run("missing authorization header", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/bookings", nil))
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("unexpected response: %d, %q", w.Code, w.Header().Get("WWW-Authenticate"))
		}
	})

	t.Run("multiple authorization headers", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/bookings", nil)
		r.Header.Add("Authorization", "Bearer a")
		r.Header.Add("Authorization", "Bearer b")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
	})

	t.Run("non-bearer scheme", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/bookings", nil)
		r.Header.Set("Authorization", "Basic abc")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
	})

	t.Run("valid bearer token attaches claims", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/bookings", nil)
		r.Header.Set("Authorization", "bearer signed-jwt")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK || !ok || got.Subject != expected.Subject {
			t.Fatalf("unexpected result: status=%d ok=%v claims=%+v", w.Code, ok, got)
		}
	})

	t.Run("unavailable keys fail closed with 503", func(t *testing.T) {
		unavailable := authhttp.Require(stubVerifier{err: token.ErrKeysUnavailable})(next)
		r := httptest.NewRequest(http.MethodGet, "/bookings", nil)
		r.Header.Set("Authorization", "Bearer signed-jwt")
		w := httptest.NewRecorder()
		unavailable.ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "verification_unavailable") {
			t.Fatalf("expected 503 verification_unavailable, got %d: %s", w.Code, w.Body.String())
		}
	})
}
