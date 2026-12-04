// Package httpapi exposes Auth IAM, token, and profile operations over HTTP.
package httpapi

import (
	"net/http"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/token"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/users"
	"github.com/cohesian-projects/auth-service/pkg/authhttp"
)

type API struct {
	ProfileQuery        users.ProfileQuery
	UpdateProfile       users.ChangeDisplayName
	LocalRegistry       iam.Registry[iam.LocalInput]
	LocalAuthentication iam.Authentication[iam.LocalInput]
	Confirmation        iam.EmailConfirmation
	Flows               iam.Flows
	Providers           map[iam.Provider]Provider
	Issuer              token.Issuer
	Verifier            token.Verifier
	JWKS                func() []token.JWK
	SecureCookies       bool
}

func (a API) Handler() http.Handler {
	mux := http.NewServeMux()
	a.publicRoutes(mux)
	require := authhttp.Require(a.Verifier)
	a.protectedReadRoutes(mux, require)
	mux.Handle("PATCH /v1/users/me", require(http.HandlerFunc(a.patchProfile)))
	return responseHeaders(mux)
}

func (a API) ReadHandler() http.Handler {
	mux := http.NewServeMux()
	a.protectedReadRoutes(mux, authhttp.Require(a.Verifier))
	return responseHeaders(mux)
}

func (a API) protectedReadRoutes(mux *http.ServeMux, require func(http.Handler) http.Handler) {
	mux.Handle("GET /v1/token/verify", require(http.HandlerFunc(a.verifyToken)))
	mux.Handle("GET /v1/users/me", require(http.HandlerFunc(a.getProfile)))
}

func (a API) publicRoutes(mux *http.ServeMux) {
	limit := newLimiter()
	passwordWorkers := make(chan struct{}, 4)
	mux.HandleFunc("POST /v1/iam/local/register", limit.wrap(withCapacity(passwordWorkers, a.localRegister)))
	mux.HandleFunc("POST /v1/iam/local/authenticate", limit.wrap(withCapacity(passwordWorkers, a.localAuthenticate)))
	mux.HandleFunc("POST /v1/iam/email/confirmation", limit.wrap(a.requestEmail))
	mux.HandleFunc("GET /v1/iam/email/confirm", a.confirmationPage)
	mux.HandleFunc("POST /v1/iam/email/confirm", limit.wrap(a.confirmEmail))
	mux.HandleFunc("GET /v1/iam/{provider}/{operation}/start", limit.wrap(a.startProvider))
	mux.HandleFunc("GET /v1/iam/{provider}/callback", limit.wrap(a.finishProvider))
	mux.HandleFunc("POST /v1/iam/{provider}/callback", limit.wrap(a.finishProvider))
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		writeJSON(w, http.StatusOK, map[string][]token.JWK{"keys": a.JWKS()})
	})
}

func responseHeaders(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}
