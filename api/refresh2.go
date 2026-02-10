// api/refresh2.go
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
// This file implements the refresh-token endpoint of the auth API.
//
// Endpoint (typical):
//   POST /auth/refresh
//
// The handler accepts a plaintext refresh token and returns:
//   - a new short-lived access token (JWT)
//   - a rotated refresh token
//
// -----------------------------------------------------------------------------
// Responsibilities
// -----------------------------------------------------------------------------
//
// - Parse and validate the incoming JSON request
// - Delegate refresh-token verification and rotation to auth.Service
// - Return new tokens in a JSON response
//
// Security properties:
// - Plaintext refresh tokens are never stored
// - Refresh token rotation is enforced
// - Unauthorized or invalid tokens return HTTP 401
//
// -----------------------------------------------------------------------------

package api

import (
	"encoding/json"
	"net/http"
)

// refreshRequest defines the expected JSON request payload.
//
// Fields:
//   - refresh_token: plaintext refresh token issued during login or refresh
type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// refreshResponse defines the JSON response payload.
//
// Fields:
//   - access_token:  newly issued JWT access token
//   - refresh_token: rotated refresh token
//   - token_type:    token type hint ("Bearer")
type refreshResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
}

// HandleRefresh handles POST requests to the refresh endpoint.
//
// Flow:
//  1. Decode JSON body
//  2. Validate presence of refresh token
//  3. Delegate verification and rotation to auth.Service
//  4. Return new tokens or HTTP 401 on failure
func (h *AuthApiHandler) HandleRefresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest

	// Decode request body
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.RefreshToken == "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	// Delegate refresh logic to auth.Service
	access, refresh, err := h.Auth.Refresh(r.Context(), req.RefreshToken)
	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// Successful refresh response
	resp := refreshResponse{
		AccessToken:  access,
		RefreshToken: refresh,
		TokenType:    "Bearer",
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
}
