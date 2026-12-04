package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/cohesian-projects/auth-service/internal/logic/auth/token"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/users"
	"github.com/cohesian-projects/auth-service/pkg/authhttp"
)

func (a API) getProfile(w http.ResponseWriter, r *http.Request) {
	claims, ok := authhttp.Claims(r.Context())
	if !ok {
		writeError(w, token.ErrInvalid)
		return
	}
	profile, err := a.ProfileQuery.Execute(r.Context(), claims.Subject)
	if err != nil {
		writeError(w, err)
		return
	}
	writeProfile(w, profile)
}

func (a API) patchProfile(w http.ResponseWriter, r *http.Request) {
	tags := r.Header.Values("If-Match")
	if len(tags) == 0 {
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "profile_version_required"})
		return
	}
	if len(tags) != 1 {
		writeError(w, users.ErrInvalidInput)
		return
	}
	version, err := parseProfileVersion(tags[0])
	if err != nil {
		writeError(w, err)
		return
	}
	var input struct {
		DisplayName *string `json:"display_name"`
	}
	if err := readJSON(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	if input.DisplayName == nil {
		writeError(w, users.ErrInvalidInput)
		return
	}
	claims, ok := authhttp.Claims(r.Context())
	if !ok {
		writeError(w, token.ErrInvalid)
		return
	}
	profile, err := a.UpdateProfile.Execute(r.Context(), claims.Subject, version, *input.DisplayName)
	if err != nil {
		writeError(w, err)
		return
	}
	writeProfile(w, profile)
}

func writeProfile(w http.ResponseWriter, profile users.Profile) {
	w.Header().Set("ETag", profileETag(profile.Version))
	writeJSON(w, http.StatusOK, profile)
}

func profileETag(version int64) string {
	return `"profile-v` + strconv.FormatInt(version, 10) + `"`
}

func parseProfileVersion(tag string) (int64, error) {
	tag = strings.TrimSpace(tag)
	raw, ok := strings.CutPrefix(tag, `"profile-v`)
	if !ok || !strings.HasSuffix(raw, `"`) {
		return 0, users.ErrInvalidInput
	}
	version, err := strconv.ParseInt(strings.TrimSuffix(raw, `"`), 10, 64)
	if err != nil || version < 1 || tag != profileETag(version) {
		return 0, users.ErrInvalidInput
	}
	return version, nil
}
