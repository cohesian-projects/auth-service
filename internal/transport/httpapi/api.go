package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/cohesian-projects/auth-service/internal/infra"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/users"
	"html/template"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/token"
	"github.com/cohesian-projects/auth-service/pkg/authhttp"
	"github.com/cohesian-tools/typy/errlay"
)

type Provider struct {
	AuthorizationURL func(infra.Flow, string) string
	Execute          func(context.Context, infra.Flow, string) (iam.Identity, error)
	FormPost         bool
}

func NewProvider[T any](formPost bool, authURL func(infra.Flow, string) string, input func(infra.Flow, string) *T,
	registry, authentication iam.IAM[T]) Provider {
	return Provider{
		AuthorizationURL: authURL,
		FormPost:         formPost,
		Execute: func(ctx context.Context, flow infra.Flow, code string) (iam.Identity, error) {
			if flow.Operation == infra.Register {
				return registry.Execute(ctx, input(flow, code))
			}
			return authentication.Execute(ctx, input(flow, code))
		},
	}
}

type API struct {
	ProfileQuery        users.ProfileQuery
	UpdateProfile       users.ChangeDisplayName
	LocalRegistry       iam.IAM[iam.LocalInput]
	LocalAuthentication iam.IAM[iam.LocalInput]
	Confirmation        iam.EmailConfirmation
	Flows               iam.Flows
	Providers           map[infra.Provider]Provider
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

func (a API) localRegister(w http.ResponseWriter, r *http.Request) {
	var input iam.LocalInput
	if err := readJSON(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	id, err := a.LocalRegistry.Execute(r.Context(), &input)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, id)
}

func (a API) localAuthenticate(w http.ResponseWriter, r *http.Request) {
	var input iam.LocalInput
	if err := readJSON(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	id, err := a.LocalAuthentication.Execute(r.Context(), &input)
	a.issue(w, r, id, err)
}

func (a API) requestEmail(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Email string `json:"email"`
	}
	if err := readJSON(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	email, err := iam.ParseEmail(input.Email)
	if err != nil {
		writeError(w, err)
		return
	}
	// Keep the public response independent of the account or mail outcome.
	if err := a.Confirmation.Request(r.Context(), email); err != nil {
		slog.Warn("email confirmation delivery failed")
	}
	w.WriteHeader(http.StatusAccepted)
}

var confirmPage = template.Must(template.New("confirm").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Confirm your email</title><main><h1>Confirm your email</h1>
<form method="post" action="/v1/iam/email/confirm">
<input type="hidden" name="user_id" value="{{.UserID}}">
<input type="hidden" name="code" value="{{.Code}}">
<button>Confirm email</button></form></main></html>`))

type confirmationInput struct {
	UserID string `json:"user_id"`
	Code   string `json:"code"`
}

func (a API) confirmationPage(w http.ResponseWriter, r *http.Request) {
	input := confirmationInput{r.URL.Query().Get("user_id"), r.URL.Query().Get("code")}
	if _, err := iam.ParseUserID(input.UserID); err != nil || len(input.Code) != 43 {
		writeError(w, iam.ErrInvalidConfirmation)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	_ = confirmPage.Execute(w, input)
}

func (a API) confirmEmail(w http.ResponseWriter, r *http.Request) {
	var input confirmationInput
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentType == "application/x-www-form-urlencoded" {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			writeError(w, iam.ErrInvalidInput)
			return
		}
		input = confirmationInput{r.PostForm.Get("user_id"), r.PostForm.Get("code")}
	} else if err := readJSON(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	if err := a.Confirmation.Confirm(r.Context(), input.UserID, input.Code); err != nil {
		writeError(w, err)
		return
	}
	if contentType == "application/x-www-form-urlencoded" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "Email confirmed. You can sign in now.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a API) startProvider(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	name := infra.Provider(r.PathValue("provider"))
	provider, ok := a.Providers[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	flow, state, browser, err := a.Flows.Start(r.Context(), name, infra.Operation(r.PathValue("operation")))
	if err != nil {
		writeError(w, err)
		return
	}
	http.SetCookie(w, a.flowCookie(name, provider, browser, int(iam.FlowLifetime/time.Second)))
	http.Redirect(w, r, provider.AuthorizationURL(flow, state), http.StatusSeeOther)
}

func (a API) finishProvider(w http.ResponseWriter, r *http.Request) {
	name := infra.Provider(r.PathValue("provider"))
	provider, ok := a.Providers[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	method := http.MethodGet
	values := r.URL.Query()
	if provider.FormPost {
		method = http.MethodPost
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if provider.FormPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			writeError(w, iam.ErrInvalidInput)
			return
		}
		values = r.PostForm
	}
	cookie := a.flowCookie(name, provider, "", -1)
	browser, err := r.Cookie(cookie.Name)
	if err != nil {
		writeError(w, iam.ErrInvalidCredentials)
		return
	}
	flow, err := a.Flows.Finish(r.Context(), name, values.Get("state"), browser.Value)
	if err != nil {
		writeError(w, err)
		return
	}
	http.SetCookie(w, cookie)
	code := values.Get("code")
	if values.Get("error") != "" || code == "" || len(code) > 4096 {
		writeError(w, iam.ErrInvalidCredentials)
		return
	}
	id, err := provider.Execute(r.Context(), flow, code)
	if err != nil {
		writeError(w, err)
		return
	}
	if flow.Operation == infra.Register {
		writeJSON(w, http.StatusOK, id)
		return
	}
	a.issue(w, r, id, nil)
}

func (a API) flowCookie(name infra.Provider, provider Provider, value string, age int) *http.Cookie {
	cookie := &http.Cookie{
		Name: "oauth_" + string(name), Value: value, Path: "/v1/iam/" + string(name) + "/callback",
		HttpOnly: true, Secure: a.SecureCookies, SameSite: http.SameSiteLaxMode, MaxAge: age,
	}
	if provider.FormPost {
		cookie.Secure = true
		cookie.SameSite = http.SameSiteNoneMode
	}
	return cookie
}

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
	claims, _ := authhttp.Claims(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"sub": claims.Subject, "iss": claims.Issuer, "aud": claims.Audience,
		"iat": claims.IssuedAt.Unix(), "exp": claims.ExpiresAt.Unix(),
	})
}

func readJSON(w http.ResponseWriter, r *http.Request, output any) error {
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentType != "application/json" {
		return iam.ErrInvalidInput
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	decoder.DisallowUnknownFields()
	var raw json.RawMessage
	if decoder.Decode(output) != nil || decoder.Decode(&raw) != io.EOF {
		return iam.ErrInvalidInput
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

type errorResponse struct {
	status int
	code   string
}

var userErrors = map[uint8]errorResponse{
	users.CodeInvalidInput:           {http.StatusBadRequest, "invalid_input"},
	users.CodeUserNotFound:           {http.StatusNotFound, "user_not_found"},
	users.CodeProfileVersionMismatch: {http.StatusPreconditionFailed, "profile_version_mismatch"},
}

var iamErrors = map[uint8]errorResponse{
	iam.CodeInvalidInput:        {http.StatusBadRequest, "invalid_input"},
	iam.CodeAlreadyRegistered:   {http.StatusConflict, "already_registered"},
	iam.CodeInvalidCredentials:  {http.StatusUnauthorized, "invalid_credentials"},
	iam.CodeEmailUnconfirmed:    {http.StatusForbidden, "email_unconfirmed"},
	iam.CodeInvalidConfirmation: {http.StatusBadRequest, "invalid_confirmation"},
	iam.CodeProviderUnavailable: {http.StatusBadGateway, "provider_unavailable"},
}

func writeError(w http.ResponseWriter, err error) {
	var response errorResponse
	var detail *errlay.Error
	switch {
	case errors.As(err, &detail) && detail.Layer() == iam.ErrorLayer:
		response = iamErrors[detail.Code()]
	case detail != nil && detail.Layer() == users.ErrorLayer:
		response = userErrors[detail.Code()]
	case errors.Is(err, token.ErrInvalid):
		w.Header().Set("WWW-Authenticate", "Bearer")
		response = errorResponse{http.StatusUnauthorized, "invalid_token"}
	}
	if response.status == 0 {
		slog.Error("auth request failed")
		response = errorResponse{http.StatusInternalServerError, "internal_error"}
	}
	writeJSON(w, response.status, map[string]string{"error": response.code})
}
