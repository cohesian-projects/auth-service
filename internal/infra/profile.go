package infra

import (
	"context"
	"errors"
	"time"
)

var (
	ErrProfileMissing         = errors.New("profile missing")
	ErrProfileVersionMismatch = errors.New("profile version changed")
)

type Profile struct {
	UserID           string     `json:"user_id"`
	Email            string     `json:"email,omitempty"`
	EmailConfirmedAt *time.Time `json:"email_confirmed_at,omitempty"`
	DisplayName      string     `json:"display_name"`
	Version          int64      `json:"version"`
}

type ProfileReader interface {
	FindProfile(context.Context, string) (Profile, error)
}

type ProfileWriter interface {
	CompareAndSetDisplayName(context.Context, string, int64, string) (Profile, error)
}
