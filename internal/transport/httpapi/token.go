package httpapi

import (
	"net/http"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/token"
	"github.com/cohesian-projects/auth-service/pkg/authhttp"
)

func (a API) issue(w http.ResponseWriter, r *http.Request, id iam.Identity, err error) {
	if err != nil {
		writeError(w, err)
		return
	}
	value, err := a.Issuer.Execute(r.Context(), token.Claims{Subject: id.UserID})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"access_token": value, "token_type": "Bearer"})
}

func (a API) verifyToken(w http.ResponseWriter, r *http.Request) {
	claims, ok := authhttp.Claims(r.Context())
	if !ok {
		writeError(w, token.ErrInvalid)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sub": claims.Subject, "iss": claims.Issuer, "aud": claims.Audience,
		"iat": claims.IssuedAt.Unix(), "exp": claims.ExpiresAt.Unix(),
	})
}
