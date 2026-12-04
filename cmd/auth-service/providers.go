package main

import (
	"errors"
	"github.com/cohesian-projects/auth-service/internal/infra"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/cohesian-projects/auth-service/infrastructure/oauth"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/cohesian-projects/auth-service/internal/transport/httpapi"
	"github.com/golang-jwt/jwt/v5"
)

func configureProviders(origin url.URL, store infra.ProviderStore) (map[infra.Provider]httpapi.Provider, error) {
	providers := make(map[infra.Provider]httpapi.Provider)
	callback := func(provider infra.Provider) string {
		address := origin
		address.Path = "/v1/iam/" + string(provider) + "/callback"
		return address.String()
	}
	googleID, googleSecret := os.Getenv("GOOGLE_CLIENT_ID"), os.Getenv("GOOGLE_CLIENT_SECRET")
	if googleID != "" || googleSecret != "" {
		if googleID == "" || googleSecret == "" {
			return nil, errors.New("configure both GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET")
		}
		google := oauth.NewGoogle(googleID, googleSecret, callback(infra.Google))
		providers[infra.Google] = provider(infra.Google, store, google, google.AuthorizationURL, false,
			func(flow infra.Flow, code string) *oauth.GoogleInput {
				return &oauth.GoogleInput{Code: code, Nonce: flow.Nonce, PKCE: flow.PKCE}
			})
	}

	appleID, teamID := os.Getenv("APPLE_CLIENT_ID"), os.Getenv("APPLE_TEAM_ID")
	appleKeyID, appleKeyFile := os.Getenv("APPLE_KEY_ID"), os.Getenv("APPLE_KEY_FILE")
	if appleID != "" || teamID != "" || appleKeyID != "" || appleKeyFile != "" {
		if appleID == "" || teamID == "" || appleKeyID == "" || appleKeyFile == "" {
			return nil, errors.New("configure APPLE_CLIENT_ID, APPLE_TEAM_ID, APPLE_KEY_ID and APPLE_KEY_FILE together")
		}
		host := origin.Hostname()
		if origin.Scheme != "https" || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
			return nil, errors.New("Apple requires an HTTPS AUTH_PUBLIC_URL with a domain name")
		}
		pem, err := os.ReadFile(appleKeyFile)
		if err != nil {
			return nil, err
		}
		key, err := jwt.ParseECPrivateKeyFromPEM(pem)
		if err != nil || key.Curve.Params().BitSize != 256 {
			return nil, errors.New("APPLE_KEY_FILE must contain an ECDSA P-256 private key")
		}
		apple := oauth.NewApple(appleID, callback(infra.Apple), teamID, appleKeyID, key)
		providers[infra.Apple] = provider(infra.Apple, store, apple, apple.AuthorizationURL, true,
			func(flow infra.Flow, code string) *oauth.AppleInput {
				return &oauth.AppleInput{Code: code, Nonce: flow.Nonce}
			})
	}

	facebookID, facebookSecret, version := os.Getenv("FACEBOOK_APP_ID"), os.Getenv("FACEBOOK_APP_SECRET"), os.Getenv("FACEBOOK_GRAPH_VERSION")
	if facebookID != "" || facebookSecret != "" || version != "" {
		validVersion, _ := regexp.MatchString(`^v[1-9][0-9]*\.[0-9]+$`, version)
		if facebookID == "" || facebookSecret == "" || !validVersion {
			return nil, errors.New("configure FACEBOOK_APP_ID, FACEBOOK_APP_SECRET and FACEBOOK_GRAPH_VERSION (e.g. v27.0)")
		}
		facebook := oauth.NewFacebook(facebookID, facebookSecret, callback(infra.Facebook), version)
		providers[infra.Facebook] = provider(infra.Facebook, store, facebook, facebook.AuthorizationURL, false,
			func(_ infra.Flow, code string) *oauth.FacebookInput { return &oauth.FacebookInput{Code: code} })
	}
	return providers, nil
}

func provider[T any](name infra.Provider, store infra.ProviderStore, verifier iam.ProviderVerifier[T],
	authURL func(infra.Flow, string) string, formPost bool, input func(infra.Flow, string) *T) httpapi.Provider {
	source := infra.ServiceProvider{Name: name}
	registry := iam.Registry[T]{Strategy: iam.FederatedRegistry[T]{Provider: source, Store: store, Verifier: verifier}}
	authentication := iam.Authentication[T]{Strategy: iam.FederatedAuthentication[T]{Provider: source, Store: store, Verifier: verifier}}
	return httpapi.NewProvider(formPost, authURL, input, registry, authentication)
}
