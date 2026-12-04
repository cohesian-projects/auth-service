// Package users separates profile queries from compare-and-set profile commands.
package users

import (
	"context"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cohesian-projects/auth-service/internal/logic/auth"
	"github.com/cohesian-tools/typy/errlay"
)

const ErrorLayer = "users"

const (
	CodeUserNotFound uint8 = iota + 1
	CodeProfileVersionMismatch
	CodeInvalidInput
)

var (
	ErrInvalidInput           = errlay.New(ErrorLayer, CodeInvalidInput, "invalid input", nil)
	ErrUserNotFound           = errlay.New(ErrorLayer, CodeUserNotFound, "user not found", nil)
	ErrProfileVersionMismatch = errlay.New(ErrorLayer, CodeProfileVersionMismatch, "profile version changed", nil)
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

type ProfileQuery struct{ Reader ProfileReader }

func (q ProfileQuery) Execute(ctx context.Context, userID string) (Profile, error) {
	if _, err := auth.ParseUserID(userID); err != nil {
		return Profile{}, ErrUserNotFound
	}
	return q.Reader.FindProfile(ctx, userID)
}

type ChangeDisplayName struct{ Writer ProfileWriter }

func (c ChangeDisplayName) Execute(ctx context.Context, userID string, version int64, displayName string) (Profile, error) {
	if _, err := auth.ParseUserID(userID); err != nil {
		return Profile{}, ErrUserNotFound
	}
	name := strings.TrimSpace(displayName)
	if version < 1 || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 100 ||
		strings.ContainsFunc(name, unicode.IsControl) {
		return Profile{}, ErrInvalidInput
	}
	return c.Writer.CompareAndSetDisplayName(ctx, userID, version, name)
}
