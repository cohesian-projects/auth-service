package sqlite

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/users"
)

func TestProjectionMigratesExistingUsersAndOnlyReadsCommittedVersions(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "primary.db")
	legacy, err := openWritable(filename)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.ExecContext(t.Context(), schema+"INSERT INTO users(id, email) VALUES ('legacy-id', 'person@example.test');")
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	primary, err := Open(t.Context(), filename)
	if err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	readPath := filepath.Join(t.TempDir(), "read.db")
	projector, err := primary.OpenProfileProjector(t.Context(), readPath)
	if err != nil {
		t.Fatal(err)
	}
	defer projector.Close()
	reader, err := OpenProfileReader(t.Context(), readPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	read := func(wantVersion int64, wantName string) {
		t.Helper()
		profile, err := reader.FindProfile(t.Context(), "legacy-id")
		if err != nil || profile.Version != wantVersion || profile.DisplayName != wantName || profile.Email != "person@example.test" {
			t.Fatalf("unexpected profile: %+v %v", profile, err)
		}
	}
	if err := projector.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	read(1, "")
	tx, err := primary.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(t.Context(), "UPDATE users SET display_name = 'Uncommitted', version = version+1 WHERE id = 'legacy-id'"); err != nil {
		t.Fatal(err)
	}
	if err := projector.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	read(1, "")
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	read(1, "")
	if err := projector.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	read(2, "Uncommitted")
}

func TestConcurrentProfileCompareAndSet(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "primary.db")
	primary, err := Open(t.Context(), filename)
	if err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	writer, err := Open(t.Context(), filename)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	user := iam.User{ID: "one"}
	if err := primary.CreateLocal(t.Context(), user, iam.Credential{Email: "local@example.test", PasswordHash: []byte("fixture")}); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	var attempts sync.WaitGroup
	for i, store := range []*Store{primary, writer} {
		attempts.Go(func() {
			_, err := store.CompareAndSetDisplayName(t.Context(), user.ID, 1, []string{"first", "second"}[i])
			results <- err
		})
	}
	attempts.Wait()
	close(results)
	successes, conflicts := 0, 0
	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, users.ErrProfileVersionMismatch):
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("got %d successful writes and %d precondition failures", successes, conflicts)
	}
}
