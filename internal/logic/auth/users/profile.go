package users

import (
	"context"
	"errors"
	"github.com/cohesian-projects/auth-service/internal/infra"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cohesian-tools/typy/errlay"
)

const ErrorLayer = "users"

const (
	CodeUserNotFound           uint8 = 1
	CodeProfileVersionMismatch       = CodeUserNotFound + 1
	CodeInvalidInput                 = CodeProfileVersionMismatch + 1
)

var (
	ErrInvalidInput           = errlay.New(ErrorLayer, CodeInvalidInput, "invalid input", nil)
	ErrUserNotFound           = errlay.New(ErrorLayer, CodeUserNotFound, "user not found", nil)
	ErrProfileVersionMismatch = errlay.New(ErrorLayer, CodeProfileVersionMismatch, "profile version changed", nil)
)

type ProfileQuery struct{ Reader infra.ProfileReader }

func (q ProfileQuery) Execute(ctx context.Context, userID string) (infra.Profile, error) {
	if _, err := iam.ParseUserID(userID); err != nil {
		return infra.Profile{}, ErrUserNotFound
	}
	profile, err := q.Reader.FindProfile(ctx, userID)
	if errors.Is(err, infra.ErrProfileMissing) {
		return infra.Profile{}, ErrUserNotFound
	}
	return profile, err
}

type ChangeDisplayName struct {
	Writer infra.ProfileWriter
}

func (c ChangeDisplayName) Execute(ctx context.Context, userID string, version int64, displayName string) (infra.Profile, error) {
	if _, err := iam.ParseUserID(userID); err != nil {
		return infra.Profile{}, ErrUserNotFound
	}
	name := strings.TrimSpace(displayName)
	if version < 1 || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 100 ||
		strings.ContainsFunc(name, unicode.IsControl) {
		return infra.Profile{}, ErrInvalidInput
	}
	profile, err := c.Writer.CompareAndSetDisplayName(ctx, userID, version, name)
	if errors.Is(err, infra.ErrProfileVersionMismatch) {
		return infra.Profile{}, ErrProfileVersionMismatch
	}
	return profile, err
}
