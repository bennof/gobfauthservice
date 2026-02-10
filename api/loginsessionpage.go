// api/loginsessionpage.go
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
// This file implements the session-based login page used for
// QR-code / external-device authentication flows.
//
// Typical use case:
//   - A user opens a protected application on a public or untrusted device
//   - The application displays a QR code or link containing a session_id
//   - The user authenticates on a trusted device (phone, laptop)
//   - The login session is approved asynchronously
//   - The original device polls this endpoint until the session is approved
//
// Endpoints (conceptual):
//   GET  /auth/session-login
//   POST /auth/session-login
//
// -----------------------------------------------------------------------------
// Design Notes
// -----------------------------------------------------------------------------
//
// - Login sessions are short-lived and stored in memory (LoginSessionManager)
// - No credentials are entered on the untrusted device
// - Tokens are only issued once the session is approved
// - Redirects use URL fragments to avoid leaking tokens to the server
//
// -----------------------------------------------------------------------------

package api

import (
	"net/http"

	"github.com/bennof/gobfwebservice/server"
	"github.com/bennof/gobfauthservice/auth"
)

// HandleSessionLoginPage dispatches GET and POST requests
// for the session-based login flow.
func (h *AuthApiHandler) HandleSessionLoginPage(w http.ResponseWriter, r *http.Request) {
	// Prevent caching of session-login pages
	w.Header().Set("Cache-Control", "no-store")

	switch r.Method {

	case http.MethodGet:
		h.HandleSessionLoginPageGet(w, r)
		return

	case http.MethodPost:
		h.HandleSessionLoginPagePost(w, r)
		return

	default:
		server.MethodNotAllowed(w, r)
	}
}

// HandleSessionLoginPageGet renders the session-login page
// or completes the login if the session has already been approved.
//
// Behavior:
//   - If session_id exists and is approved:
//     → issue tokens and redirect
//   - If session_id exists but is pending:
//     → render waiting page
//   - If no session_id is provided:
//     → create a new login session
func (h *AuthApiHandler) HandleSessionLoginPageGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	result := &loginRequestData{
		Path:          h.UrlPath,
		Error:         "",
		Success:       false,
		IsSessionPage: true,
	}

	result.Redirect = q.Get("redirect")
	result.SessionId = q.Get("session_id")

	// Existing session: check approval state
	if result.SessionId != "" {
		uid, err := h.SessionMgr.GetUserFromSession(result.SessionId)

		switch err {

		case auth.ErrSessionNotFound:
			// Invalid or expired session
			server.Forbidden(w, r)
			return

		case nil:
			// Session approved → issue tokens and redirect
			access, refresh, _, _, err :=
				h.Auth.GetTokensFromUserID(r.Context(), *uid)
			if err != nil {
				server.Forbidden(w, r)
				return
			}

			http.Redirect(
				w,
				r,
				result.Redirect+
					"#access_token="+access+
					"&refresh_token="+refresh,
				http.StatusSeeOther,
			)
			return

			// auth.ErrNotApproved → fall through and render waiting page
		}
	} else {
		// No session_id → create a new login session
		result.SessionId = h.SessionMgr.CreateLoginSession()
	}

	// Validate redirect target
	if !h.isAllowedRedirect(result.Redirect) {
		result.Redirect = h.RedirectTo
	}

	h.renderForm(w, r, result)
}

// HandleSessionLoginPagePost is used by the polling client
// to check whether a login session has been approved.
//
// Response semantics:
//   - {"status":"pending"}   → session exists but not approved
//   - {"status":"accepted"}  → session approved
//   - {"error":"no session"} → invalid or expired session
func (h *AuthApiHandler) HandleSessionLoginPagePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		server.BadRequest(w, r)
		return
	}

	sessionID := r.FormValue("session_id")

	err := h.SessionMgr.TestLoginSession(sessionID)
	switch err {

	case auth.ErrNotApproved:
		writeJSON(w, http.StatusOK, []byte(`{"status":"pending"}`))
		return

	case nil:
		writeJSON(w, http.StatusOK, []byte(`{"status":"accepted"}`))
		return

	default:
		writeJSON(w, http.StatusOK, []byte(`{"error":"no session"}`))
		return
	}
}

// writeJSON writes a raw JSON response with the given status code.
//
// This helper is intentionally minimal to avoid additional dependencies.
func writeJSON(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
