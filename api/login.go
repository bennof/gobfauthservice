// api/login.go
//
// Thin HTTP adapter for login.
// All security logic is delegated to auth.Service.

package api

import (
	"encoding/json"
	"net/http"

	"github.com/bennof/gobfauthservice/auth"
)

type LoginHandler struct {
	Auth *auth.Service
}

func NewLoginHandler(auth *auth.Service) *LoginHandler {
	return &LoginHandler{Auth: auth}
}

func (h *LoginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	access, refresh, _, expiresIn, err :=
		h.Auth.Login(r.Context(), req.Username, req.Password)

	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	resp := loginResponse{
		AccessToken:  access,
		RefreshToken: refresh,
		TokenType:    "Bearer",
		ExpiresIn:    int64(expiresIn),
	}

	if h.Auth.UseCookieAuth {
		http.SetCookie(w, &http.Cookie{
			Name:     "access_token",
			Value:    access,
			Path:     "/",
			HttpOnly: true,
			Secure:   true, // in dev ggf. false
			SameSite: http.SameSiteLaxMode,
		})
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
}
