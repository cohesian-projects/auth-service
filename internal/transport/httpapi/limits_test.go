package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/users"
)

func TestRequestLimiterReturns429AfterBurst(t *testing.T) {
	limiter := newLimiter()
	handler := limiter.wrap(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	for i := range 12 {
		r := httptest.NewRequest(http.MethodPost, "/v1/iam/local/register", nil)
		r.RemoteAddr = "127.0.0.1:43210"
		w := httptest.NewRecorder()
		handler(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("request %d returned %d, want 200", i+1, w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/iam/local/register", nil)
	r.RemoteAddr = "127.0.0.1:43210"
	w := httptest.NewRecorder()
	handler(w, r)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("expected 429 with Retry-After=1, got %d (%q)", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestWithCapacityReturns503WhenSaturated(t *testing.T) {
	slots := make(chan struct{}, 1)
	slots <- struct{}{}
	handler := withCapacity(slots, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	w := httptest.NewRecorder()
	handler(w, httptest.NewRequest(http.MethodPost, "/v1/iam/local/authenticate", nil))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "try_again") {
		t.Fatalf("expected 503 try_again, got %d: %s", w.Code, w.Body.String())
	}
}

func TestWriteErrorMapsUsersLayer(t *testing.T) {
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{users.ErrInvalidInput, http.StatusBadRequest, "invalid_input"},
		{users.ErrUserNotFound, http.StatusNotFound, "user_not_found"},
		{users.ErrProfileVersionMismatch, http.StatusPreconditionFailed, "profile_version_mismatch"},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		writeError(w, tc.err)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) {
			t.Fatalf("writeError(%v) = %d %s, want %d %s", tc.err, w.Code, w.Body.String(), tc.status, tc.code)
		}
	}
}
