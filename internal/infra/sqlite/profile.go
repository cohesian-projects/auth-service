package sqlite

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/users"
)

var _ users.ProfileReader = (*ProfileReader)(nil)

const profileBatchSize = 128

//go:embed profiles.sql
var profileMigration string

const projectionSchema = `
CREATE TABLE IF NOT EXISTS user_profiles (
	id TEXT PRIMARY KEY NOT NULL,
	email TEXT,
	email_confirmed_at INTEGER,
	display_name TEXT NOT NULL,
	version INTEGER NOT NULL,
	sequence INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS profile_projection (
	id INTEGER PRIMARY KEY CHECK(id = 1),
	cursor INTEGER NOT NULL,
	source_id TEXT NOT NULL
) STRICT;
`

func migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	switch version {
	case 0:
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, profileMigration); err != nil {
			return err
		}
	case 1:
	default:
		return fmt.Errorf("unsupported primary database schema: %d", version)
	}
	return tx.Commit()
}

func (s *Store) CompareAndSetDisplayName(ctx context.Context, id string, version int64, displayName string) (users.Profile, error) {
	row := s.db.QueryRowContext(ctx, `
		UPDATE users SET display_name = ?, version = version + 1
		WHERE id = ? AND version = ?
		RETURNING id, email, email_confirmed_at, display_name, version`, displayName, id, version)
	profile, err := scanProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return users.Profile{}, users.ErrProfileVersionMismatch
	}
	return profile, err
}

type ProfileReader struct{ db *sql.DB }

func OpenProfileReader(ctx context.Context, filename string) (*ProfileReader, error) {
	path, err := databasePath(filename)
	if err != nil {
		return nil, err
	}
	db, err := openReadOnly(path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	var cursor int64
	if err := db.QueryRowContext(ctx, "SELECT cursor FROM profile_projection WHERE id = 1").Scan(&cursor); err != nil {
		db.Close()
		return nil, fmt.Errorf("open profile read database: %w", err)
	}
	return &ProfileReader{db: db}, nil
}

func openReadOnly(path string) (*sql.DB, error) {
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	return sql.Open("sqlite", dsn.String())
}

func (r *ProfileReader) Close() error { return r.db.Close() }

func (r *ProfileReader) FindProfile(ctx context.Context, id string) (users.Profile, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, email, email_confirmed_at, display_name, version
		FROM user_profiles WHERE id = ?`, id)
	profile, err := scanProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return users.Profile{}, users.ErrUserNotFound
	}
	return profile, err
}

func scanProfile(row *sql.Row) (users.Profile, error) {
	var profile users.Profile
	var email sql.NullString
	var confirmed sql.NullInt64
	if err := row.Scan(&profile.UserID, &email, &confirmed, &profile.DisplayName, &profile.Version); err != nil {
		return users.Profile{}, err
	}
	profile.Email = email.String
	if confirmed.Valid {
		at := time.Unix(confirmed.Int64, 0).UTC()
		profile.EmailConfirmedAt = &at
	}
	return profile, nil
}

type ProfileProjector struct {
	source *sql.DB
	target *sql.DB
}

func (s *Store) OpenProfileProjector(ctx context.Context, filename string) (*ProfileProjector, error) {
	path, err := databasePath(filename)
	if err != nil {
		return nil, err
	}
	source, err := os.Stat(s.filename)
	if err != nil {
		return nil, err
	}
	target, err := os.Stat(path)
	if err == nil && os.SameFile(source, target) {
		return nil, errors.New("profile and primary databases must be separate files")
	}
	db, err := openWritable(path)
	if err != nil {
		return nil, err
	}
	var sourceID string
	if err := s.db.QueryRowContext(ctx, "SELECT source_id FROM profile_source WHERE id = 1").Scan(&sourceID); err != nil {
		db.Close()
		return nil, err
	}
	if err := initializeProjection(ctx, db, sourceID); err != nil {
		db.Close()
		return nil, err
	}
	reader, err := openReadOnly(s.filename)
	if err != nil {
		db.Close()
		return nil, err
	}
	reader.SetMaxOpenConns(1)
	return &ProfileProjector{source: reader, target: db}, nil
}

func initializeProjection(ctx context.Context, db *sql.DB, sourceID string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, projectionSchema); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO profile_projection(id, cursor, source_id) VALUES (1, 0, ?)
		ON CONFLICT(id) DO NOTHING`, sourceID); err != nil {
		return err
	}
	var boundSource string
	if err := tx.QueryRowContext(ctx, "SELECT source_id FROM profile_projection WHERE id = 1").Scan(&boundSource); err != nil {
		return err
	}
	if boundSource != sourceID {
		return errors.New("profile database is already bound to a different primary database")
	}
	return tx.Commit()
}

func (p *ProfileProjector) Close() error { return errors.Join(p.source.Close(), p.target.Close()) }

// Run copies committed changes to the projection until the context is canceled.
func (p *ProfileProjector) Run(ctx context.Context) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := p.Sync(ctx); err != nil && ctx.Err() == nil {
				slog.Error("profile projection update failed", "error", err)
			}
		}
	}
}

// Sync applies a single batch and advances the checkpoint in the same transaction.
func (p *ProfileProjector) Sync(ctx context.Context) error {
	tx, err := p.target.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var cursor int64
	if err := tx.QueryRowContext(ctx, "SELECT cursor FROM profile_projection WHERE id = 1").Scan(&cursor); err != nil {
		return err
	}
	rows, err := p.source.QueryContext(ctx, `
		SELECT c.sequence, c.user_id, u.email, u.email_confirmed_at, u.display_name, u.version
		FROM profile_changes c LEFT JOIN users u ON u.id = c.user_id
		WHERE c.sequence > ? ORDER BY c.sequence LIMIT ?`, cursor, profileBatchSize)
	if err != nil {
		return err
	}
	defer rows.Close()
	start := cursor
	for rows.Next() {
		var id string
		var email, name sql.NullString
		var confirmed, version sql.NullInt64
		if err := rows.Scan(&cursor, &id, &email, &confirmed, &name, &version); err != nil {
			return err
		}
		if !version.Valid {
			_, err = tx.ExecContext(ctx, "DELETE FROM user_profiles WHERE id = ?", id)
		} else {
			_, err = tx.ExecContext(ctx, `
				INSERT INTO user_profiles(id, email, email_confirmed_at, display_name, version, sequence)
				VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT(id) DO UPDATE SET email = excluded.email,
					email_confirmed_at = excluded.email_confirmed_at,
					display_name = excluded.display_name, version = excluded.version, sequence = excluded.sequence
				WHERE user_profiles.sequence < excluded.sequence`, id, email, confirmed, name, version, cursor)
		}
		if err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if cursor != start {
		if _, err := tx.ExecContext(ctx, "UPDATE profile_projection SET cursor = ? WHERE id = 1", cursor); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func databasePath(filename string) (string, error) {
	if filename == "" {
		return "", errors.New("database filename is required")
	}
	return filepath.Abs(filename)
}
