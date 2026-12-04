package iam

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/url"
	"time"
)

const confirmationLifetime = 30 * time.Minute

type ConfirmationCode struct {
	UserID string
	Digest [32]byte
}

type ConfirmationStore interface {
	PrepareConfirmation(context.Context, string, [32]byte, time.Time, time.Time) (string, error)
	DiscardConfirmation(context.Context, ConfirmationCode) error
	ConfirmEmail(context.Context, ConfirmationCode, time.Time) error
}

type ConfirmationSender interface {
	SendConfirmation(context.Context, string, string) error
}

type EmailConfirmation struct {
	Store  ConfirmationStore
	Sender ConfirmationSender
	Link   url.URL
}

func (e EmailConfirmation) Request(ctx context.Context, input string) error {
	email, err := ParseEmail(input)
	if err != nil {
		return err
	}
	code := RandomCode(32)
	digest := sha256.Sum256([]byte(code))
	now := time.Now()
	expires := now.Add(confirmationLifetime)
	id, err := e.Store.PrepareConfirmation(ctx, email, digest, now, expires)
	if err != nil || id == "" {
		return err
	}

	link := e.Link
	query := link.Query()
	query.Set("user_id", id)
	query.Set("code", code)
	link.RawQuery = query.Encode()
	if err := e.Sender.SendConfirmation(ctx, email, link.String()); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		return errors.Join(err, e.Store.DiscardConfirmation(cleanup, ConfirmationCode{UserID: id, Digest: digest}))
	}
	return nil
}

func (e EmailConfirmation) Confirm(ctx context.Context, userID, code string) error {
	if _, err := ParseUserID(userID); err != nil || len(code) != 43 {
		return ErrInvalidConfirmation
	}
	return e.Store.ConfirmEmail(ctx, ConfirmationCode{UserID: userID, Digest: sha256.Sum256([]byte(code))}, time.Now())
}
