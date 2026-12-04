package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
)

func (s *Store) SaveFlow(ctx context.Context, flow iam.Flow, state, browser [32]byte, now, expires time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM oauth_flows WHERE expires_at <= ?", now.Unix()); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO oauth_flows(state_digest, browser_digest, provider, operation, nonce, pkce, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, state[:], browser[:], flow.Provider, flow.Operation, flow.Nonce, flow.PKCE, expires.Unix())
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ConsumeFlow(ctx context.Context, provider iam.Provider, state, browser [32]byte, now time.Time) (iam.Flow, error) {
	var flow iam.Flow
	err := s.db.QueryRowContext(ctx, `
		DELETE FROM oauth_flows
		WHERE state_digest = ? AND browser_digest = ? AND provider = ? AND expires_at > ?
		RETURNING provider, operation, nonce, pkce`, state[:], browser[:], provider, now.Unix()).
		Scan(&flow.Provider, &flow.Operation, &flow.Nonce, &flow.PKCE)
	if errors.Is(err, sql.ErrNoRows) {
		return iam.Flow{}, iam.ErrFlowUnavailable
	}
	return flow, err
}
