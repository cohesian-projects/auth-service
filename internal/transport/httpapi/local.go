package httpapi

import (
	"net/http"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
)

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
