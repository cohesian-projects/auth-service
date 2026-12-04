package httpapi_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"github.com/cohesian-projects/auth-service/internal/infra"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/users"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	accessjwt "github.com/cohesian-projects/auth-service/infrastructure/jwt"
	"github.com/cohesian-projects/auth-service/infrastructure/sqlite"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/cohesian-projects/auth-service/internal/transport/httpapi"
)

type mailbox struct{ link string }

func (m *mailbox) SendConfirmation(_ context.Context, _, link string) error {
	m.link = link
	return nil
}

type fakeProvider struct{}

func (fakeProvider) Verify(_ context.Context, code *string) (iam.ProviderAccount, error) {
	return iam.ProviderAccount{Subject: *code, VerifiedEmail: "person@example.com"}, nil
}

func setup(t *testing.T) (http.Handler, *mailbox, *sqlite.ProfileProjector) {
	t.Helper()
	store, err := sqlite.Open(t.Context(), filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	readPath := filepath.Join(t.TempDir(), "read.db")
	projector, err := store.OpenProfileProjector(t.Context(), readPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { projector.Close() })
	reader, err := sqlite.OpenProfileReader(t.Context(), readPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := accessjwt.NewKeySet(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	link, err := url.Parse("https://auth.example.test/v1/iam/email/confirm")
	if err != nil {
		t.Fatal(err)
	}
	sender := &mailbox{}
	p := infra.ServiceProvider{Name: infra.Google}
	adapter := httpapi.NewProvider(false, func(_ infra.Flow, state string) string {
		return "https://provider.example.test/auth?state=" + state
	}, func(_ infra.Flow, code string) *string { return &code },
		iam.Registry[string]{Strategy: iam.FederatedRegistry[string]{Provider: p, Store: store, Verifier: fakeProvider{}}},
		iam.Authentication[string]{Strategy: iam.FederatedAuthentication[string]{Provider: p, Store: store, Verifier: fakeProvider{}}})
	api := httpapi.API{
		ProfileQuery:        users.ProfileQuery{Reader: reader},
		UpdateProfile:       users.ChangeDisplayName{Writer: store},
		LocalRegistry:       iam.Registry[iam.LocalInput]{Strategy: iam.LocalRegistry{Store: store}},
		LocalAuthentication: iam.Authentication[iam.LocalInput]{Strategy: iam.LocalAuthentication{Store: store}},
		Confirmation:        iam.EmailConfirmation{Store: store, Sender: sender, Link: *link},
		Flows:               iam.Flows{Store: store},
		Providers:           map[infra.Provider]httpapi.Provider{infra.Google: adapter},
		Issuer:              accessjwt.Issuer{PrivateKey: key, Issuer: "https://auth.example.test", Audience: "test", TTL: time.Minute},
		Verifier:            accessjwt.Verifier{KeySet: keys, Issuer: "https://auth.example.test", Audience: "test"},
		JWKS:                keys.JWKS, SecureCookies: true,
	}
	return api.Handler(), sender, projector
}

func request(t *testing.T, handler http.Handler, method, endpoint string, body any, headers map[string]string, status int) *httptest.ResponseRecorder {
	t.Helper()
	var buffer bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buffer).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, endpoint, &buffer)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		r.Header.Set(key, value)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s returned %d, want %d: %s", method, r.URL.Path, w.Code, status, w.Body.String())
	}
	return w
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var result T
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestLocalRegistrationConfirmationAndToken(t *testing.T) {
	handler, sender, _ := setup(t)
	input := iam.LocalInput{Email: "Person@EXAMPLE.COM", Password: "a long example passphrase"}
	register := "/v1/iam/local/register"
	authenticate := "/v1/iam/local/authenticate"
	identity := decode[iam.Identity](t, request(t, handler, "POST", register, input, nil, http.StatusCreated))
	if _, err := iam.ParseUserID(identity.UserID); err != nil {
		t.Fatal(err)
	}
	request(t, handler, "POST", register, input, nil, http.StatusConflict)
	request(t, handler, "POST", authenticate, input, nil, http.StatusForbidden)
	request(t, handler, "POST", "/v1/iam/email/confirmation", map[string]string{"email": input.Email}, nil, http.StatusAccepted)
	link, err := url.Parse(sender.link)
	if err != nil || link.Query().Get("user_id") != identity.UserID {
		t.Fatalf("unexpected confirmation link")
	}
	request(t, handler, "GET", link.RequestURI(), nil, nil, http.StatusOK)
	request(t, handler, "POST", authenticate, input, nil, http.StatusForbidden)
	confirm := map[string]string{"user_id": identity.UserID, "code": link.Query().Get("code")}
	request(t, handler, "POST", link.Path, confirm, nil, http.StatusNoContent)
	request(t, handler, "POST", link.Path, confirm, nil, http.StatusBadRequest)
	signed := decode[map[string]string](t, request(t, handler, "POST", authenticate, input, nil, http.StatusOK))
	claims := decode[map[string]any](t, request(t, handler, "GET", "/v1/token/verify", nil,
		map[string]string{"Authorization": "Bearer " + signed["access_token"]}, http.StatusOK))
	if claims["sub"] != identity.UserID || len(claims) != 5 {
		t.Fatalf("unexpected access token claims: %+v", claims)
	}
	jwks := request(t, handler, "GET", "/.well-known/jwks.json", nil, nil, http.StatusOK).Body.String()
	if !strings.Contains(jwks, `"alg":"RS256"`) || strings.Contains(jwks, `"d":`) {
		t.Fatalf("unexpected JWKS: %s", jwks)
	}
}

func TestProviderIdentityAndBrowserFlow(t *testing.T) {
	handler, _, _ := setup(t)
	local := decode[iam.Identity](t, request(t, handler, "POST", "/v1/iam/local/register",
		iam.LocalInput{Email: "person@example.com", Password: "a long example passphrase"}, nil, http.StatusCreated))
	start := func(operation string) (string, map[string]string) {
		t.Helper()
		w := request(t, handler, "GET", "/v1/iam/google/"+operation+"/start", nil, nil, http.StatusSeeOther)
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
			t.Fatalf("unexpected flow cookie")
		}
		return "/v1/iam/google/callback?code=provider-subject&state=" + location.Query().Get("state"),
			map[string]string{"Cookie": cookies[0].Name + "=" + cookies[0].Value}
	}
	endpoint, cookie := start("authenticate")
	request(t, handler, "GET", endpoint, nil, cookie, http.StatusUnauthorized)
	endpoint, cookie = start("register")
	request(t, handler, "GET", endpoint, nil, nil, http.StatusUnauthorized)
	federated := decode[iam.Identity](t, request(t, handler, "GET", endpoint, nil, cookie, http.StatusOK))
	if local.UserID == federated.UserID {
		t.Fatal("provider identity was joined to the local credential")
	}
	request(t, handler, "GET", endpoint, nil, cookie, http.StatusUnauthorized)
	endpoint, cookie = start("register")
	retry := decode[iam.Identity](t, request(t, handler, "GET", endpoint, nil, cookie, http.StatusOK))
	if federated != retry {
		t.Fatal("repeat registration changed the user ID")
	}
	endpoint, cookie = start("authenticate")
	signed := decode[map[string]string](t, request(t, handler, "GET", endpoint, nil, cookie, http.StatusOK))
	claims := decode[map[string]any](t, request(t, handler, "GET", "/v1/token/verify", nil,
		map[string]string{"Authorization": "Bearer " + signed["access_token"]}, http.StatusOK))
	if claims["sub"] != federated.UserID {
		t.Fatalf("provider sign-in returned the wrong subject: %+v", claims)
	}
}

func TestProtectedProfileReadAndConditionalWrite(t *testing.T) {
	handler, _, projector := setup(t)
	endpoint := "/v1/users/me"
	body := map[string]string{"display_name": "Lucas"}
	request(t, handler, "GET", endpoint, nil, nil, http.StatusUnauthorized)
	request(t, handler, "PATCH", endpoint, body, nil, http.StatusUnauthorized)

	w := request(t, handler, "GET", "/v1/iam/google/register/start", nil, nil, http.StatusSeeOther)
	state := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return location.Query().Get("state")
	}
	callback := "/v1/iam/google/callback?code=profile-owner&state="
	cookie := w.Result().Cookies()[0]
	identity := decode[iam.Identity](t, request(t, handler, "GET", callback+state(w), nil,
		map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}, http.StatusOK))
	w = request(t, handler, "GET", "/v1/iam/google/authenticate/start", nil, nil, http.StatusSeeOther)
	cookie = w.Result().Cookies()[0]
	signed := decode[map[string]string](t, request(t, handler, "GET", callback+state(w), nil,
		map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}, http.StatusOK))
	headers := map[string]string{"Authorization": "Bearer " + signed["access_token"]}

	request(t, handler, "GET", endpoint, nil, headers, http.StatusNotFound)
	if err := projector.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	w = request(t, handler, "GET", endpoint, nil, headers, http.StatusOK)
	profile := decode[infra.Profile](t, w)
	if profile.UserID != identity.UserID || profile.DisplayName != "" {
		t.Fatalf("unexpected initial profile: %+v", profile)
	}
	request(t, handler, "PATCH", endpoint, body, headers, http.StatusPreconditionRequired)
	headers["If-Match"] = w.Header().Get("ETag")
	modified := decode[infra.Profile](t, request(t, handler, "PATCH", endpoint, body, headers, http.StatusOK))
	if modified.DisplayName != "Lucas" || modified.Version != profile.Version+1 {
		t.Fatalf("unexpected updated profile: %+v", modified)
	}
	request(t, handler, "PATCH", endpoint, map[string]string{"display_name": "Other"}, headers, http.StatusPreconditionFailed)
	stale := decode[infra.Profile](t, request(t, handler, "GET", endpoint, nil, headers, http.StatusOK))
	if stale.Version != profile.Version {
		t.Fatalf("expected the read version before projection sync, got %d", stale.Version)
	}
	if err := projector.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	latest := decode[infra.Profile](t, request(t, handler, "GET", endpoint, nil, headers, http.StatusOK))
	if latest.Version != modified.Version || latest.DisplayName != "Lucas" {
		t.Fatalf("the read projection did not catch up: %+v", latest)
	}
}
