// api/verify.go
//
// Token verification endpoint for reverse proxies (nginx, traefik, envoy).
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner

package api

import (
	"encoding/json"
	"net/http"

	"github.com/bennof/gobfauthservice/auth"
)

type VerifyHandler struct {
	Auth *auth.Service
}

func NewVerifyHandler(auth *auth.Service) *VerifyHandler {
	return &VerifyHandler{Auth: auth}
}

// ServeHTTP verifies a JWT access token using the request body.
// Intended for nginx auth_request usage.
func (h *VerifyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	claims, err := h.Auth.JWT.Verify(req.Token)
	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// nginx only needs the status code,
	// but returning JSON is useful for debugging.
	resp := verifyResponse{
		Valid:  true,
		UserID: claims.UserID,
		Role:   claims.Role,
		Issuer: claims.Issuer,
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}
