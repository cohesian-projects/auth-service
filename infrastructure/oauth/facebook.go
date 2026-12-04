package oauth

import (
	"context"
	"encoding/json"
	"github.com/cohesian-projects/auth-service/internal/infra"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"golang.org/x/oauth2"
)

type FacebookInput struct{ Code string }

type Facebook struct {
	client *http.Client
	config oauth2.Config
	graph  string
}

func NewFacebook(appID, secret, redirect, version string) Facebook {
	graph := "https://graph.facebook.com/" + version
	return Facebook{
		client: HTTPClient(),
		config: oauth2.Config{
			ClientID: appID, ClientSecret: secret, RedirectURL: redirect,
			Endpoint: oauth2.Endpoint{AuthURL: "https://www.facebook.com/" + version + "/dialog/oauth"},
		},
		graph: graph,
	}
}

func (f Facebook) AuthorizationURL(_ infra.Flow, state string) string {
	return f.config.AuthCodeURL(state)
}

func (f Facebook) Verify(ctx context.Context, input *FacebookInput) (iam.ProviderAccount, error) {
	if input == nil || input.Code == "" {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	client := f.client
	exchange := url.Values{
		"client_id": {f.config.ClientID}, "client_secret": {f.config.ClientSecret},
		"redirect_uri": {f.config.RedirectURL}, "code": {input.Code},
	}
	var access struct {
		Token string `json:"access_token"`
	}
	if err := getGraph(ctx, client, f.graph+"/oauth/access_token?"+exchange.Encode(), "", &access); err != nil {
		return iam.ProviderAccount{}, err
	}
	if access.Token == "" {
		return iam.ProviderAccount{}, iam.ErrProviderUnavailable
	}
	query := url.Values{"input_token": {access.Token}}
	var response struct {
		Data struct {
			AppID         json.Number `json:"app_id"`
			UserID        json.Number `json:"user_id"`
			Type          string      `json:"type"`
			Valid         bool        `json:"is_valid"`
			ExpiresAt     int64       `json:"expires_at"`
			DataExpiresAt int64       `json:"data_access_expires_at"`
		} `json:"data"`
	}
	if err := getGraph(ctx, client, f.graph+"/debug_token?"+query.Encode(), f.config.ClientID+"|"+f.config.ClientSecret, &response); err != nil {
		return iam.ProviderAccount{}, err
	}
	data, now := response.Data, time.Now().Unix()
	if !data.Valid || data.Type != "USER" || data.AppID.String() != f.config.ClientID ||
		(data.ExpiresAt != 0 && data.ExpiresAt <= now) || (data.DataExpiresAt != 0 && data.DataExpiresAt <= now) {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	return iam.ProviderAccount{Subject: data.UserID.String()}, nil
}

func getGraph(ctx context.Context, client *http.Client, endpoint, bearer string, output any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return iam.ErrProviderUnavailable
	}
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := client.Do(request)
	if err != nil {
		return iam.ErrProviderUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusBadRequest || response.StatusCode == http.StatusUnauthorized {
		return iam.ErrInvalidCredentials
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(output) != nil {
		return iam.ErrProviderUnavailable
	}
	return nil
}
