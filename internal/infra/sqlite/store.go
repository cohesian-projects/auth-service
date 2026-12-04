package sqlite

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/users"
	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var (
	_ iam.LocalStore        = (*Store)(nil)
	_ iam.ProviderStore     = (*Store)(nil)
	_ iam.ConfirmationStore = (*Store)(nil)
	_ iam.FlowStore         = (*Store)(nil)
	_ users.ProfileWriter   = (*Store)(nil)
)

//go:embed schema.sql
var schema string

type Store struct {
	db       *sql.DB
	filename string
}

func Open(ctx context.Context, filename string) (*Store, error) {
	path, err := databasePath(filename)
	if err != nil {
		return nil, err
	}
	db, err := openWritable(path)
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize database: %w", err)
	}
	return &Store{db: db, filename: path}, nil
}

func openWritable(path string) (*sql.DB, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open database file: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) CreateLocal(ctx context.Context, user iam.User, credential iam.Credential) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := insertUser(ctx, tx, user); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO credentials(user_id, email, password_hash) VALUES (?, ?, ?)", user.ID, credential.Email, credential.PasswordHash)
	var constraint *sqlite.Error
	if errors.As(err, &constraint) && constraint.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE {
		return iam.ErrCredentialConflict
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) FindLocal(ctx context.Context, email string) (iam.User, iam.Credential, error) {
	var user iam.User
	var credential iam.Credential
	var confirmed sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT u.id, u.email, u.email_confirmed_at, c.email, c.password_hash
		FROM credentials c JOIN users u ON u.id = c.user_id WHERE c.email = ?`, email).
		Scan(&user.ID, &user.Email, &confirmed, &credential.Email, &credential.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return iam.User{}, iam.Credential{}, nil
	}
	if confirmed.Valid {
		at := time.Unix(confirmed.Int64, 0).UTC()
		user.EmailConfirmedAt = &at
	}
	return user, credential, err
}

func (s *Store) RegisterProvider(ctx context.Context, user iam.User, identity iam.ProviderIdentity) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var existing string
	err = tx.QueryRowContext(ctx, "SELECT user_id FROM provider_identities WHERE provider = ? AND subject = ?", identity.Provider, identity.Subject).Scan(&existing)
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if err := insertUser(ctx, tx, user); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO provider_identities(provider, subject, user_id) VALUES (?, ?, ?)", identity.Provider, identity.Subject, user.ID); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return user.ID, nil
}

func (s *Store) FindProvider(ctx context.Context, identity iam.ProviderIdentity) (string, error) {
	var result string
	err := s.db.QueryRowContext(ctx, "SELECT user_id FROM provider_identities WHERE provider = ? AND subject = ?", identity.Provider, identity.Subject).Scan(&result)
	if errors.Is(err, sql.ErrNoRows) {
		return "", iam.ErrProviderIdentityMissing
	}
	return result, err
}

func insertUser(ctx context.Context, tx *sql.Tx, user iam.User) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO users(id, email) VALUES (?, NULLIF(?, ''))", user.ID, user.Email)
	return err
}

func (s *Store) PrepareConfirmation(ctx context.Context, email string, digest [32]byte, now, expires time.Time) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO email_confirmations(user_id, digest, created_at, expires_at)
		SELECT u.id, ?, ?, ? FROM users u JOIN credentials c ON c.user_id = u.id
		WHERE c.email = ? AND u.email_confirmed_at IS NULL
		ON CONFLICT(user_id) DO UPDATE SET digest = excluded.digest,
			created_at = excluded.created_at, expires_at = excluded.expires_at
		WHERE email_confirmations.created_at <= ?
		RETURNING user_id`, digest[:], now.Unix(), expires.Unix(), email, now.Add(-time.Minute).Unix()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (s *Store) DiscardConfirmation(ctx context.Context, code iam.ConfirmationCode) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM email_confirmations WHERE user_id = ? AND digest = ?", code.UserID, code.Digest[:])
	return err
}

func (s *Store) ConfirmEmail(ctx context.Context, code iam.ConfirmationCode, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, "DELETE FROM email_confirmations WHERE user_id = ? AND digest = ? AND expires_at > ?", code.UserID, code.Digest[:], now.Unix())
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return iam.ErrConfirmationExpired
	}
	if _, err := tx.ExecContext(ctx, "UPDATE users SET email_confirmed_at = ?, version = version + 1 WHERE id = ?", now.Unix(), code.UserID); err != nil {
		return err
	}
	return tx.Commit()
}
