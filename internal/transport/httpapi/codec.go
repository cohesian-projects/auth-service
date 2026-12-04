package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/token"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/users"
	"github.com/cohesian-tools/typy/errlay"
)

var errInvalidRequest = errors.New("invalid request")

func readJSON(w http.ResponseWriter, r *http.Request, output any) error {
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentType != "application/json" {
		return errInvalidRequest
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	decoder.DisallowUnknownFields()
	var raw json.RawMessage
	if decoder.Decode(output) != nil || decoder.Decode(&raw) != io.EOF {
		return errInvalidRequest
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
	case errors.As(err, &detail):
		switch detail.Layer() {
		case iam.ErrorLayer:
			response = iamErrors[detail.Code()]
		case users.ErrorLayer:
			response = userErrors[detail.Code()]
		}
	case errors.Is(err, errInvalidRequest):
		response = errorResponse{http.StatusBadRequest, "invalid_input"}
	case errors.Is(err, token.ErrInvalid):
		w.Header().Set("WWW-Authenticate", "Bearer")
		response = errorResponse{http.StatusUnauthorized, "invalid_token"}
	}
	if response.status == 0 {
		slog.Error("auth request failed", "error", err)
		response = errorResponse{http.StatusInternalServerError, "internal_error"}
	}
	writeJSON(w, response.status, map[string]string{"error": response.code})
}
