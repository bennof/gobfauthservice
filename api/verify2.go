// api/verify2.go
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
// This file implements the token verification endpoint of the auth API.
//
// Endpoint (typical):
//   POST /auth/verify
//
// The endpoint is designed to be usable by:
//   - reverse proxies (e.g. nginx auth_request)
//   - backend services
//   - debugging / inspection tools
//
// Unlike middleware-based JWT validation, this endpoint explicitly accepts
// a token in the request body and returns a verification result.
//
// -----------------------------------------------------------------------------
// Responsibilities
// -----------------------------------------------------------------------------
//
// - Accept a plaintext JWT access token in JSON form
// - Verify signature, issuer, and expiration via auth.JWTService
// - Return HTTP 200 if the token is valid
// - Return HTTP 401 if the token is invalid
//
// Design notes:
// - nginx typically only inspects the HTTP status code
// - returning JSON is still useful for debugging and development
// - no Authorization header is required
//
// -----------------------------------------------------------------------------

package api

import (
	"encoding/json"
	"net/http"
)

// verifyResponse defines the JSON response payload.
//
// Fields:
//   - valid:   indicates whether the token is valid
//   - user_id: subject/user identifier (optional)
//   - role:    authorization role (optional)
//   - issuer:  token issuer (optional)
type verifyResponse struct {
	Valid  bool   `json:"valid"`
	UserID string `json:"user_id,omitempty"`
	Role   string `json:"role,omitempty"`
	Issuer string `json:"issuer,omitempty"`
}

// HandleVerify verifies a JWT access token.
//
// Expected request body:
//
//	{
//	  "token": "<jwt access token>"
//	}
//
// Behavior:
//   - HTTP 200 if token is valid
//   - HTTP 401 if token is missing or invalid
func (h *AuthApiHandler) HandleVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}

	// Decode request body
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// Verify token using JWT service
	claims, err := h.Auth.JWT.Verify(req.Token)
	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// Successful verification response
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
