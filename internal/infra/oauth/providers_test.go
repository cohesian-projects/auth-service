package oauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func jsonResponse(body string) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)),
	}, nil
}

func TestOIDCProviderExchanges(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	appleKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const clientID = "client"
	const nonce = "browser-nonce"
	const callback = "https://auth.example.test/callback"
	const googleIssuer = "https://accounts.google.com"
	fakeClient := func(issuer string, verifyForm func(*http.Request)) *http.Client {
		t.Helper()
		signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": issuer, "aud": clientID, "sub": "provider-user", "nonce": nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
			"email": "person@example.com", "email_verified": true,
		}).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Client{Transport: transport(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodPost || request.ParseForm() != nil ||
				request.PostForm.Get("code") != "authorization-code" || request.PostForm.Get("redirect_uri") != callback {
				t.Fatal("unexpected provider code exchange")
			}
			verifyForm(request)
			return jsonResponse(`{"access_token":"test","id_token":"` + signed + `"}`)
		})}
	}
	staticKeys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	t.Run("Google", func(t *testing.T) {
		provider := NewGoogle(clientID, "client-secret", callback)
		provider.verifier = oidc.NewVerifier(googleIssuer, staticKeys, &oidc.Config{ClientID: clientID})
		provider.client = fakeClient(googleIssuer, func(r *http.Request) {
			if r.PostForm.Get("code_verifier") != "pkce" {
				t.Fatal("missing PKCE verifier")
			}
		})
		account, err := provider.Verify(t.Context(), &GoogleInput{Code: "authorization-code", Nonce: nonce, PKCE: "pkce"})
		if err != nil || account.Subject != "provider-user" || account.VerifiedEmail != "person@example.com" {
			t.Fatalf("Google identity verification failed: %+v, %v", account, err)
		}
		_, err = provider.Verify(t.Context(), &GoogleInput{Code: "authorization-code", Nonce: "expired-flow", PKCE: "pkce"})
		if !errors.Is(err, iam.ErrInvalidCredentials) {
			t.Fatalf("wrong browser nonce returned %v", err)
		}
	})
	t.Run("Apple", func(t *testing.T) {
		provider := NewApple(clientID, callback, "team", "id", appleKey)
		provider.verifier = oidc.NewVerifier(appleIssuer, staticKeys, &oidc.Config{ClientID: clientID})
		provider.client = fakeClient(appleIssuer, func(r *http.Request) {
			parsed, err := jwt.Parse(r.PostForm.Get("client_secret"), func(secret *jwt.Token) (any, error) {
				if secret.Header["kid"] != "id" {
					t.Fatal("missing Apple signing key ID")
				}
				return &appleKey.PublicKey, nil
			}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithIssuer("team"), jwt.WithSubject(clientID), jwt.WithAudience(appleIssuer))
			if err != nil || !parsed.Valid {
				t.Fatalf("invalid Apple client secret: %v", err)
			}
		})
		account, err := provider.Verify(t.Context(), &AppleInput{Code: "authorization-code", Nonce: nonce})
		if err != nil || account.Subject != "provider-user" {
			t.Fatalf("Apple identity verification failed: %+v, %v", account, err)
		}
	})
}

func TestFacebookChecksAppScopedSubject(t *testing.T) {
	provider := NewFacebook("123", "secret", "https://auth.example.test/callback", "v27.0")
	appID := "123"
	provider.client = &http.Client{Transport: transport(func(request *http.Request) (*http.Response, error) {
		switch request.URL.Path {
		case "/v27.0/oauth/access_token":
			if request.URL.Query().Get("code") != "authorization-code" {
				t.Fatal("missing Facebook authorization code")
			}
			return jsonResponse(`{"access_token":"provider-token"}`)
		case "/v27.0/debug_token":
			if request.URL.Query().Get("input_token") != "provider-token" ||
				request.Header.Get("Authorization") != "Bearer 123|secret" {
				t.Fatal("missing Facebook token inspection credentials")
			}
			return jsonResponse(`{"data":{"app_id":` + appID + `,"user_id":"456","type":"USER","is_valid":true}}`)
		default:
			t.Fatalf("unexpected Facebook endpoint: %s", request.URL.Path)
			return nil, nil
		}
	})}
	account, err := provider.Verify(t.Context(), &FacebookInput{Code: "authorization-code"})
	if err != nil || account.Subject != "456" {
		t.Fatalf("Facebook identity verification failed: %+v, %v", account, err)
	}
	appID = "789"
	_, err = provider.Verify(t.Context(), &FacebookInput{Code: "authorization-code"})
	if !errors.Is(err, iam.ErrInvalidCredentials) {
		t.Fatalf("other app returned %v", err)
	}
}
