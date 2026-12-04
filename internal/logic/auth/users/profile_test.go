package users_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cohesian-projects/auth-service/internal/logic/auth"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/users"
)

type stubReader struct {
	profiles map[string]users.Profile
}

func (s stubReader) FindProfile(_ context.Context, id string) (users.Profile, error) {
	profile, ok := s.profiles[id]
	if !ok {
		return users.Profile{}, users.ErrUserNotFound
	}
	return profile, nil
}

type stubWriter struct {
	profiles map[string]users.Profile
}

func (s *stubWriter) CompareAndSetDisplayName(_ context.Context, id string, version int64, name string) (users.Profile, error) {
	profile, ok := s.profiles[id]
	if !ok || profile.Version != version {
		return users.Profile{}, users.ErrProfileVersionMismatch
	}
	profile.DisplayName = name
	profile.Version++
	s.profiles[id] = profile
	return profile, nil
}

func TestProfileQueryValidatesUserIDAndReadsProjection(t *testing.T) {
	id := auth.NewUserID()
	query := users.ProfileQuery{Reader: stubReader{profiles: map[string]users.Profile{
		id: {UserID: id, DisplayName: "Maya", Version: 1},
	}}}

	if _, err := query.Execute(t.Context(), "not-a-valid-id"); !errors.Is(err, users.ErrUserNotFound) {
		t.Fatalf("invalid user ID returned %v, want %v", err, users.ErrUserNotFound)
	}
	if _, err := query.Execute(t.Context(), auth.NewUserID()); !errors.Is(err, users.ErrUserNotFound) {
		t.Fatalf("missing profile returned %v, want %v", err, users.ErrUserNotFound)
	}
	profile, err := query.Execute(t.Context(), id)
	if err != nil || profile.DisplayName != "Maya" || profile.Version != 1 {
		t.Fatalf("unexpected profile: %+v, %v", profile, err)
	}
}

func TestChangeDisplayNameValidatesInputAndVersion(t *testing.T) {
	id := auth.NewUserID()
	writer := &stubWriter{profiles: map[string]users.Profile{
		id: {UserID: id, DisplayName: "Maya", Version: 1},
	}}
	command := users.ChangeDisplayName{Writer: writer}

	if _, err := command.Execute(t.Context(), "bad-id", 1, "Ada"); !errors.Is(err, users.ErrUserNotFound) {
		t.Fatalf("invalid user ID returned %v", err)
	}
	invalid := []struct {
		name    string
		version int64
		value   string
	}{
		{"zero version", 0, "Ada"},
		{"control character", 1, "Ada\nLovelace"},
		{"over 100 runes", 1, strings.Repeat("a", 101)},
		{"invalid utf8", 1, string([]byte{0xff, 0xfe})},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := command.Execute(t.Context(), id, tc.version, tc.value); !errors.Is(err, users.ErrInvalidInput) {
				t.Fatalf("got %v, want %v", err, users.ErrInvalidInput)
			}
		})
	}

	updated, err := command.Execute(t.Context(), id, 1, "  Ada  ")
	if err != nil || updated.DisplayName != "Ada" || updated.Version != 2 {
		t.Fatalf("unexpected updated profile: %+v, %v", updated, err)
	}
	if _, err := command.Execute(t.Context(), id, 1, "Grace"); !errors.Is(err, users.ErrProfileVersionMismatch) {
		t.Fatalf("stale version returned %v, want %v", err, users.ErrProfileVersionMismatch)
	}
	cleared, err := command.Execute(t.Context(), id, 2, "   ")
	if err != nil || cleared.DisplayName != "" || cleared.Version != 3 {
		t.Fatalf("clearing display name failed: %+v, %v", cleared, err)
	}
}
