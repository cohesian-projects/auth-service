package httpapi

import (
	"html/template"
	"io"
	"log/slog"
	"mime"
	"net/http"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
)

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
		slog.Warn("email confirmation delivery failed", "error", err)
	}
	w.WriteHeader(http.StatusAccepted)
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
			writeError(w, errInvalidRequest)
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
