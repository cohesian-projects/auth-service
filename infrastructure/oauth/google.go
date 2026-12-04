package oauth

import (
	"context"
	"github.com/cohesian-projects/auth-service/internal/infra"
	"net/http"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const providerTimeout = 8 * time.Second

type GoogleInput struct {
	Code  string
	Nonce string
	PKCE  string
}

type Google struct {
	client   *http.Client
	config   oauth2.Config
	verifier *oidc.IDTokenVerifier
}

func NewGoogle(clientID, secret, redirect string) Google {
	client := HTTPClient()
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), client), "https://www.googleapis.com/oauth2/v3/certs")
	return Google{
		client: client,
		config: oauth2.Config{
			ClientID: clientID, ClientSecret: secret, RedirectURL: redirect,
			Endpoint: oauth2.Endpoint{AuthURL: google.Endpoint.AuthURL, TokenURL: google.Endpoint.TokenURL, AuthStyle: oauth2.AuthStyleInParams},
			Scopes:   []string{"openid", "email"},
		},
		verifier: oidc.NewVerifier("https://accounts.google.com", keys, &oidc.Config{ClientID: clientID, SupportedSigningAlgs: []string{"RS256"}}),
	}
}

func (g Google) AuthorizationURL(flow infra.Flow, state string) string {
	return g.config.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", flow.Nonce), oauth2.S256ChallengeOption(flow.PKCE))
}

func (g Google) Verify(ctx context.Context, input *GoogleInput) (iam.ProviderAccount, error) {
	if input == nil || input.Code == "" || input.PKCE == "" {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, g.client)
	response, err := g.config.Exchange(ctx, input.Code, oauth2.VerifierOption(input.PKCE))
	if err != nil {
		return iam.ProviderAccount{}, exchangeError(err)
	}
	return verifyIDToken(ctx, g.verifier, tokenFrom(response), input.Nonce, g.config.ClientID)
}
