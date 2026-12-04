package iam_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
)

type memoryLocalStore struct {
	users       map[string]iam.User
	credentials map[string]iam.Credential
}

func newMemoryLocalStore() *memoryLocalStore {
	return &memoryLocalStore{
		users:       make(map[string]iam.User),
		credentials: make(map[string]iam.Credential),
	}
}

func (m *memoryLocalStore) CreateLocal(_ context.Context, user iam.User, cred iam.Credential) error {
	if _, exists := m.credentials[cred.Email]; exists {
		return iam.ErrCredentialConflict
	}
	m.users[cred.Email] = user
	m.credentials[cred.Email] = cred
	return nil
}

func (m *memoryLocalStore) FindLocal(_ context.Context, email string) (iam.User, iam.Credential, error) {
	return m.users[email], m.credentials[email], nil
}

func TestLocalRegistryAndAuthentication(t *testing.T) {
	store := newMemoryLocalStore()
	register := iam.Registry[iam.LocalInput]{Strategy: iam.LocalRegistry{Store: store}}
	authenticate := iam.Authentication[iam.LocalInput]{Strategy: iam.LocalAuthentication{Store: store}}

	if _, err := register.Execute(t.Context(), &iam.LocalInput{Email: "a@example.com", Password: "short"}); !errors.Is(err, iam.ErrInvalidInput) {
		t.Fatalf("short password returned %v", err)
	}
	input := &iam.LocalInput{Email: "Person@Example.COM", Password: "a long example passphrase"}
	id, err := register.Execute(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ParseUserID(id.UserID); err != nil {
		t.Fatalf("invalid generated user ID: %v", err)
	}
	if _, err := register.Execute(t.Context(), input); !errors.Is(err, iam.ErrAlreadyRegistered) {
		t.Fatalf("duplicate registration returned %v", err)
	}
	if _, err := authenticate.Execute(t.Context(), input); !errors.Is(err, iam.ErrEmailUnconfirmed) {
		t.Fatalf("unconfirmed sign-in returned %v", err)
	}
	if _, err := authenticate.Execute(t.Context(), &iam.LocalInput{Email: "unknown@example.com", Password: input.Password}); !errors.Is(err, iam.ErrInvalidCredentials) {
		t.Fatalf("unknown user returned %v", err)
	}

	confirmedAt := time.Now().UTC()
	user := store.users["person@example.com"]
	user.EmailConfirmedAt = &confirmedAt
	store.users["person@example.com"] = user

	signed, err := authenticate.Execute(t.Context(), input)
	if err != nil || signed != id {
		t.Fatalf("confirmed sign-in returned %+v, %v", signed, err)
	}
	if _, err := authenticate.Execute(t.Context(), &iam.LocalInput{Email: input.Email, Password: "wrong passphrase value"}); !errors.Is(err, iam.ErrInvalidCredentials) {
		t.Fatalf("wrong password returned %v", err)
	}
}

type stubProviderStore struct {
	identities map[iam.ProviderIdentity]string
}

func (s *stubProviderStore) RegisterProvider(_ context.Context, user iam.User, id iam.ProviderIdentity) (string, error) {
	if existing, ok := s.identities[id]; ok {
		return existing, nil
	}
	s.identities[id] = user.ID
	return user.ID, nil
}

func (s *stubProviderStore) FindProvider(_ context.Context, id iam.ProviderIdentity) (string, error) {
	existing, ok := s.identities[id]
	if !ok {
		return "", iam.ErrProviderIdentityMissing
	}
	return existing, nil
}

type stubVerifier struct {
	account iam.ProviderAccount
	err     error
}

func (s stubVerifier) Verify(_ context.Context, _ *string) (iam.ProviderAccount, error) {
	return s.account, s.err
}

func TestFederatedRegistryAndAuthentication(t *testing.T) {
	store := &stubProviderStore{identities: make(map[iam.ProviderIdentity]string)}
	verifier := stubVerifier{account: iam.ProviderAccount{Subject: "sub-123", VerifiedEmail: "person@example.com"}}
	provider := iam.ServiceProvider{Name: iam.Google}

	reg := iam.Registry[string]{Strategy: iam.FederatedRegistry[string]{Provider: provider, Verifier: verifier, Store: store}}
	authOp := iam.Authentication[string]{Strategy: iam.FederatedAuthentication[string]{Provider: provider, Verifier: verifier, Store: store}}

	code := "auth-code"
	if _, err := authOp.Execute(t.Context(), &code); !errors.Is(err, iam.ErrInvalidCredentials) {
		t.Fatalf("unregistered provider sign-in returned %v", err)
	}
	first, err := reg.Execute(t.Context(), &code)
	if err != nil {
		t.Fatal(err)
	}
	second, err := reg.Execute(t.Context(), &code)
	if err != nil || second != first {
		t.Fatalf("repeat registration changed user ID: %+v vs %+v, %v", first, second, err)
	}
	authed, err := authOp.Execute(t.Context(), &code)
	if err != nil || authed != first {
		t.Fatalf("federated sign-in returned %+v, %v", authed, err)
	}
}

type stubConfirmationStore struct {
	userID    string
	digest    [32]byte
	discarded bool
}

func (s *stubConfirmationStore) PrepareConfirmation(_ context.Context, _ string, digest [32]byte, _, _ time.Time) (string, error) {
	s.digest = digest
	return s.userID, nil
}

func (s *stubConfirmationStore) DiscardConfirmation(_ context.Context, _ iam.ConfirmationCode) error {
	s.discarded = true
	return nil
}

func (s *stubConfirmationStore) ConfirmEmail(_ context.Context, code iam.ConfirmationCode, _ time.Time) error {
	if code.UserID != s.userID || code.Digest != s.digest {
		return iam.ErrConfirmationExpired
	}
	return nil
}

type stubSender struct {
	err error
}

func (s stubSender) SendConfirmation(_ context.Context, _, _ string) error { return s.err }

func TestEmailConfirmationDiscardsCodeOnDeliveryFailure(t *testing.T) {
	store := &stubConfirmationStore{userID: auth.NewUserID()}
	link, _ := url.Parse("https://auth.example.test/v1/iam/email/confirm")
	confirmation := iam.EmailConfirmation{
		Store:  store,
		Sender: stubSender{err: errors.New("smtp unavailable")},
		Link:   *link,
	}
	if err := confirmation.Request(t.Context(), "person@example.com"); err == nil {
		t.Fatal("expected delivery error")
	}
	if !store.discarded {
		t.Fatal("expected confirmation code to be discarded when delivery fails")
	}
	if err := confirmation.Confirm(t.Context(), "bad-id", "short"); !errors.Is(err, iam.ErrInvalidConfirmation) {
		t.Fatalf("invalid confirmation input returned %v", err)
	}
}
