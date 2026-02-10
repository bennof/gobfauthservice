// api/login2.go
//
// Package api provides HTTP handlers for the authentication service.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file implements the JSON-based login endpoint:
//
//   POST /auth/json/login
//
// It is intended for:
//   - Single Page Applications (SPA)
//   - native clients
//   - scripts and API consumers
//
// In contrast to the HTML login page, this handler:
//   - accepts credentials as JSON
//   - returns tokens as JSON
//   - does not perform redirects
//
// -----------------------------------------------------------------------------
// Request / Response
// -----------------------------------------------------------------------------
//
// Request (JSON):
//   {
//     "username": "alice",
//     "password": "secret"
//   }
//
// Response (JSON):
//   {
//     "access_token":  "...",
//     "refresh_token": "...",
//     "token_type":    "Bearer",
//     "expires_in":    900
//   }
//
// -----------------------------------------------------------------------------
// Design Notes
// -----------------------------------------------------------------------------
//
// - All authentication logic is delegated to auth.Service
// - This handler only:
//     * parses JSON
//     * maps errors to HTTP status codes
//     * serializes the response
//
// - Optional cookie-based auth is supported via Auth.UseCookieAuth
//   (useful for browser-based setups without JS token handling)
//
// -----------------------------------------------------------------------------

package api

import (
	"encoding/json"
	"net/http"
)

// loginRequest is the expected JSON payload for a login attempt.
type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// loginResponse is the JSON response returned on successful login.
type loginResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

// HandleLogin handles JSON-based authentication requests.
//
// Endpoint:
//
//	POST /auth/json/login
func (h *AuthApiHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest

	// -----------------------------------------------------------------
	// Decode request body
	// -----------------------------------------------------------------
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	// -----------------------------------------------------------------
	// Delegate authentication to auth.Service
	// -----------------------------------------------------------------
	access, refresh, _, expiresIn, err :=
		h.Auth.Login(r.Context(), req.Username, req.Password)

	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// -----------------------------------------------------------------
	// Build response
	// -----------------------------------------------------------------
	resp := loginResponse{
		AccessToken:  access,
		RefreshToken: refresh,
		TokenType:    "Bearer",
		ExpiresIn:    int64(expiresIn),
	}

	// -----------------------------------------------------------------
	// Optional cookie-based auth
	// -----------------------------------------------------------------
	if h.Auth.UseCookieAuth {
		http.SetCookie(w, &http.Cookie{
			Name:     "access_token",
			Value:    access,
			Path:     "/",
			HttpOnly: true,
			Secure:   true, // in development this may be set to false
			SameSite: http.SameSiteLaxMode,
		})
	}

	// -----------------------------------------------------------------
	// Write response
	// -----------------------------------------------------------------
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
}
