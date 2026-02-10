// api/refresh.go
//
// Package api provides HTTP handlers for the auth service.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This handler exposes the refresh-token flow via HTTP.
//
// Responsibilities:
//   - Decode the incoming JSON request
//   - Delegate the complete refresh logic to auth.Service
//   - Translate domain errors into HTTP responses
//
// Design notes:
//   - NO security logic here
//   - NO persistence logic here
//   - This handler is a thin transport adapter
//
// -----------------------------------------------------------------------------

package api

import (
	"encoding/json"
	"net/http"

	"github.com/bennof/gobfauthservice/auth"
)

// RefreshHandler handles refresh-token based access token renewal.
type RefreshHandler struct {
	Auth *auth.Service
}

func NewRefreshHandler(auth *auth.Service) *RefreshHandler {
	return &RefreshHandler{Auth: auth}
}

// refreshRequest is the expected JSON request payload.

// refreshResponse is the JSON response payload.

// ServeHTTP implements http.Handler.
func (h *RefreshHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.RefreshToken == "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	// Delegate to auth.Service
	access, refresh, err := h.Auth.Refresh(r.Context(), req.RefreshToken)
	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	resp := refreshResponse{
		AccessToken:  access,
		RefreshToken: refresh,
		TokenType:    "Bearer",
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
}
