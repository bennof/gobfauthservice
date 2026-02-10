// api/loginpage2.go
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
// This file implements the HTML-based login page endpoint:
//
//   GET  /auth/login
//   POST /auth/login
//
// The handler serves a classic username/password login form and supports
// two login modes:
//
// 1. Direct login
//    - User submits credentials
//    - On success, the browser is redirected
//    - Access and refresh tokens are returned in the URL fragment
//
// 2. Session-based login (for QR / external device flows)
//    - A temporary login session ID is provided via query or form
//    - After successful authentication, the session is marked as approved
//    - No tokens are sent to the browser directly
//
// -----------------------------------------------------------------------------
// Design Notes
// -----------------------------------------------------------------------------
//
// - This handler renders HTML templates only
// - All authentication logic is delegated to auth.Service
// - Redirect targets are strictly validated to avoid open redirects
// - Tokens are never placed in query parameters (only URL fragments)
//
// -----------------------------------------------------------------------------

package api

import (
	"log"
	"net/http"
	"net/url"

	"github.com/bennof/gobfwebservice/server"
)

// loginRequestData is the template context used to render the login page.
type loginRequestData struct {
	SessionId     string `json:"session_id"` // Optional login session identifier
	Redirect      string `json:"redirect"`   // Target URL after successful login
	Path          string `json:"login_path"` // Login endpoint path
	Error         string `json:"error"`      // Error message (if any)
	Success       bool   `json:"success"`    // Whether login was successful
	IsSessionPage bool   // Whether this is a session-based login flow
}

// HandleLoginPage dispatches GET and POST requests for the login page.
func (h *AuthApiHandler) HandleLoginPage(w http.ResponseWriter, r *http.Request) {
	// Prevent caching of login pages
	w.Header().Set("Cache-Control", "no-store")

	switch r.Method {

	case http.MethodGet:
		h.HandleLoginPageGet(w, r)
		return

	case http.MethodPost:
		h.HandleLoginPagePost(w, r)
		return

	default:
		server.MethodNotAllowed(w, r)
	}
}

// HandleLoginPageGet renders the login form.
//
// It reads optional query parameters:
//   - redirect:   redirect target after login
//   - session_id: login session identifier (for QR / external login)
func (h *AuthApiHandler) HandleLoginPageGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	result := &loginRequestData{
		Path:    h.UrlPath,
		Error:   "",
		Success: false,
	}

	result.Redirect = q.Get("redirect")
	result.SessionId = q.Get("session_id")

	// Validate redirect target
	if !h.isAllowedRedirect(result.Redirect) {
		result.Redirect = h.RedirectTo
	}

	log.Println(result.Redirect)
	h.renderForm(w, r, result)
}

// HandleLoginPagePost processes submitted login credentials.
//
// Behavior:
//   - On invalid credentials: re-render form with error
//   - With session_id: approve login session (no redirect)
//   - Without session_id: redirect and attach tokens as URL fragment
func (h *AuthApiHandler) HandleLoginPagePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		server.BadRequest(w, r)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")
	redirect := r.FormValue("redirect")
	sessionID := r.FormValue("session_id")

	// Validate redirect target
	if !h.isAllowedRedirect(redirect) {
		redirect = h.RedirectTo
	}

	// Authenticate user
	access, refresh, uid, _, err := h.Auth.Login(
		r.Context(),
		username,
		password,
	)
	if err != nil {
		h.renderForm(w, r, &loginRequestData{
			SessionId: sessionID,
			Redirect:  redirect,
			Path:      h.UrlPath,
			Error:     "Invalid credentials",
		})
		return
	}

	// Session-based login: approve session, do not redirect
	if sessionID != "" {
		h.SessionMgr.SetUserToSession(sessionID, uid)

		h.renderForm(w, r, &loginRequestData{
			SessionId: sessionID,
			Redirect:  redirect,
			Path:      h.UrlPath,
			Success:   true,
		})
		return
	}

	// Direct login: redirect with tokens in URL fragment
	http.Redirect(
		w,
		r,
		redirect+"#access_token="+access+"&refresh_token="+refresh,
		http.StatusSeeOther,
	)
}

// renderForm renders the login HTML template.
func (h *AuthApiHandler) renderForm(w http.ResponseWriter, r *http.Request, data *loginRequestData) {
	_ = h.Templates.Render(w, h.TemplateName, data)
}

// isAllowedRedirect validates redirect targets to prevent open redirects.
//
// Rules:
//   - Relative URLs are allowed
//   - Absolute URLs must use HTTPS
//   - Host must be in AllowedHosts list
func (h *AuthApiHandler) isAllowedRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}

	if !u.IsAbs() {
		if len(u.Path) == 0 {
			return false
		}
		return true // internal redirect
	}

	if u.Scheme != "https" {
		return false
	}

	for _, host := range h.AllowedHosts {
		if u.Host == host {
			return true
		}
	}
	return false
}
