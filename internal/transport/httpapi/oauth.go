package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
)

type Provider struct {
	AuthorizationURL func(iam.Flow, string) string
	Execute          func(context.Context, iam.Flow, string) (iam.Identity, error)
	FormPost         bool
}

func NewProvider[T any](formPost bool, authURL func(iam.Flow, string) string, input func(iam.Flow, string) *T,
	registry iam.Registry[T], authentication iam.Authentication[T]) Provider {
	return Provider{
		AuthorizationURL: authURL,
		FormPost:         formPost,
		Execute: func(ctx context.Context, flow iam.Flow, code string) (iam.Identity, error) {
			if flow.Operation == iam.Register {
				return registry.Execute(ctx, input(flow, code))
			}
			return authentication.Execute(ctx, input(flow, code))
		},
	}
}

func (a API) startProvider(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	name := iam.Provider(r.PathValue("provider"))
	provider, ok := a.Providers[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	flow, state, browser, err := a.Flows.Start(r.Context(), name, iam.Operation(r.PathValue("operation")))
	if err != nil {
		writeError(w, err)
		return
	}
	http.SetCookie(w, a.flowCookie(name, provider, browser, int(iam.FlowLifetime/time.Second)))
	http.Redirect(w, r, provider.AuthorizationURL(flow, state), http.StatusSeeOther)
}

func (a API) finishProvider(w http.ResponseWriter, r *http.Request) {
	name := iam.Provider(r.PathValue("provider"))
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
			writeError(w, errInvalidRequest)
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
	if flow.Operation == iam.Register {
		writeJSON(w, http.StatusOK, id)
		return
	}
	a.issue(w, r, id, nil)
}

func (a API) flowCookie(name iam.Provider, provider Provider, value string, age int) *http.Cookie {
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
