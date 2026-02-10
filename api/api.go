// auth_api.go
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
// This file defines AuthApiHandler, a unified HTTP handler that serves as the
// public entry point for all authentication-related endpoints.
//
// The handler is intended to be mounted under a dedicated authentication
// namespace, typically:
//
//   /auth/
//
// This avoids mixing authentication concerns with application routing and
// makes the API explicit and easy to reason about.
//
// -----------------------------------------------------------------------------
// Exposed Endpoints (example mounting: /auth/)
// -----------------------------------------------------------------------------
//
//   GET  /auth/login
//       Renders the HTML login page for human users.
//
//   POST /auth/json/login
//       JSON-based login endpoint.
//       Used by SPAs, scripts, or API clients.
//
//   POST /auth/refresh
//       Exchanges a valid refresh token for a new access token.
//
//   POST /auth/verify
//       Verifies an access token and returns basic claims.
//       Intended for reverse proxies (e.g. nginx auth_request).
//
// -----------------------------------------------------------------------------
// Design Notes
// -----------------------------------------------------------------------------
//
// - This handler intentionally dispatches internally based on r.URL.Path.
//   This keeps routing logic local and avoids spreading auth concerns across
//   many small handlers.
//
// - auth.Service encapsulates all domain and security logic:
//     * password verification
//     * JWT issuing and verification
//     * refresh token lifecycle
//     * key rotation
//
// - The api layer is responsible ONLY for:
//     * HTTP semantics (status codes, request parsing)
//     * HTML vs JSON representation
//     * orchestration of auth.Service calls
//
// - Login sessions (for QR / second-device login flows) are optional and
//   backed by an in-memory store with TTL.
//
// -----------------------------------------------------------------------------

package api

import (
	"net/http"
	"time"

	"github.com/bennof/gobfwebservice/server"
	"github.com/bennof/gobfwebservice/templates"
	"github.com/bennof/gobfauthservice/auth"
)

// AuthApiHandler is the central HTTP handler for the authentication API.
type AuthApiHandler struct {
	// Auth is the high-level authentication service.
	Auth *auth.Service

	// Templates are used to render the HTML login page.
	Templates *templates.TemplateSet

	// TemplateName is the name of the login template.
	TemplateName string

	// SessionMgr manages short-lived login sessions
	// (e.g. QR-code or second-device approval flows).
	SessionMgr auth.LoginSessionManager

	// RedirectTo defines the default redirect target after successful login.
	RedirectTo string

	// UrlPath is the base path under which this handler is mounted
	// (e.g. "/auth/").
	UrlPath string

	// AllowedHosts restricts absolute redirect targets to a known whitelist.
	AllowedHosts []string
}

// AuthApiHandlerConfig defines optional configuration values.
type AuthApiHandlerConfig struct {
	TemplateName string        `json:"template"`
	RedirectTo   string        `json:"default_redirect"`
	UrlPath      string        `json:"auth_url"`
	AllowedHosts []string      `json:"allowed_hosts"`
	Session_ttl  time.Duration `json:"session_login_ttl"`
}

// DefaultAuthApiHandlerConfig returns a safe default configuration.
func DefaultAuthApiHandlerConfig() AuthApiHandlerConfig {
	return AuthApiHandlerConfig{
		TemplateName: "login.html",
		RedirectTo:   "/",
		UrlPath:      "/auth/",
		AllowedHosts: []string{},
		Session_ttl:  5 * time.Minute,
	}
}

// NewAuthApi creates a new AuthApiHandler.
//
// The handler is fully self-contained and can be mounted directly
// on an http.ServeMux.
func NewAuthApi(
	authService *auth.Service,
	tmpls *templates.TemplateSet,
	cfg ...AuthApiHandlerConfig,
) *AuthApiHandler {

	// Start with defaults
	c := DefaultAuthApiHandlerConfig()
	if len(cfg) > 0 {
		c = cfg[0]
	}

	return &AuthApiHandler{
		Auth:         authService,
		Templates:    tmpls,
		TemplateName: c.TemplateName,
		RedirectTo:   c.RedirectTo,
		UrlPath:      c.UrlPath,
		AllowedHosts: c.AllowedHosts,
		SessionMgr:   auth.NewMemLoginSessionMgr(c.Session_ttl),
	}
}

// ServeHTTP dispatches authentication requests based on URL path.
func (h *AuthApiHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {

	case h.UrlPath + "login":
		// GET: render login page
		// POST: submit login form
		h.HandleLoginPage(w, r)
		return

	case h.UrlPath + "login/session":
		// GET: render login page
		h.HandleSessionLoginPage(w, r)
		return

	case h.UrlPath + "json/login":
		// JSON-based login (username/password)
		h.HandleLogin(w, r)
		return

	case h.UrlPath + "refresh":
		// Refresh access token using refresh token
		h.HandleRefresh(w, r)
		return

	case h.UrlPath + "verify":
		// Verify access token (e.g. nginx auth_request)
		h.HandleVerify(w, r)
		return

	default:
		server.NotFound(w, r)
		return
	}
}
