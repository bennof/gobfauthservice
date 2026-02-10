// middleware/jwt_auth.go
//
// Package middleware provides HTTP middleware components for authentication
// and authorization based on JSON Web Tokens (JWT).
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file implements JWT-based middleware that can be composed into HTTP
// handler chains.
//
// Responsibilities:
//
//   - Authentication:
//     * Verify JWT access tokens provided via the Authorization header
//     * Reject unauthenticated requests early (HTTP 401)
//
//   - Authorization:
//     * Enforce role-based access control (RBAC)
//     * Reject unauthorized roles (HTTP 403)
//
// Design principles:
//
//   - Clear separation of concerns:
//       * JWTAuth     → authentication (who are you?)
//       * RequireRole → authorization (are you allowed?)
//   - Stateless operation (no database access)
//   - Context-based claim propagation
//
// Typical usage:
//
//   middleware.JWTAuth(authSvc)(
//       middleware.RequireRole("admin")(
//           handler,
//       ),
//   )
//
// -----------------------------------------------------------------------------

package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/bennof/gobfwebservice/middleware"
	"github.com/bennof/gobfauthservice/auth"
)

// ctxKeyJWTClaims is an unexported context key type.
//
// Using a private, unique type avoids collisions with other context values.
type ctxKeyJWTClaims struct{}

// -----------------------------------------------------------------------------
// Authentication middleware
// -----------------------------------------------------------------------------

// JWTAuth validates a JWT access token provided via the Authorization header.
//
// Expected header format:
//
//	Authorization: Bearer <access-token>
//
// Behavior:
//   - OPTIONS requests are passed through unmodified (CORS preflight support)
//   - On success:
//   - The token is verified using auth.Service.JWT
//   - *auth.JWTClaims are injected into the request context
//   - On failure:
//   - Responds with HTTP 401 Unauthorized
//
// This middleware performs authentication only.
// It does NOT enforce any role or permission checks.
func JWTAuth(authSvc *auth.Service) middleware.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

			// Allow CORS preflight requests to pass through untouched
			if r.Method == http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}

			// Read Authorization header
			h := r.Header.Get("Authorization")
			if h == "" {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}

			// Enforce Bearer token scheme
			if !strings.HasPrefix(strings.ToLower(h), "bearer ") {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}

			// Extract token string
			tokenString := strings.TrimSpace(h[len("Bearer "):])

			// Verify token and extract claims
			claims, err := authSvc.JWT.Verify(tokenString)
			if err != nil {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}

			// Inject claims into request context
			ctx := context.WithValue(r.Context(), ctxKeyJWTClaims{}, claims)

			// Continue with augmented context
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// GetJWTClaims extracts JWT claims from a request context.
//
// Returns:
//   - (*auth.JWTClaims, true) if claims are present
//   - (nil, false) otherwise
//
// This helper is typically used by authorization middleware or handlers
// that require access to authenticated user information.
func GetJWTClaims(ctx context.Context) (*auth.JWTClaims, bool) {
	v := ctx.Value(ctxKeyJWTClaims{})
	c, ok := v.(*auth.JWTClaims)
	return c, ok
}

// -----------------------------------------------------------------------------
// Authorization middleware
// -----------------------------------------------------------------------------

// RequireRole enforces role-based authorization.
//
// Preconditions:
//   - JWTAuth middleware MUST have run before this middleware
//
// Behavior:
//   - Extracts JWT claims from context
//   - Verifies that the user's role is one of the allowed roles
//   - On failure:
//   - HTTP 403 Forbidden
//
// Example:
//
//	middleware.JWTAuth(authSvc)(
//	    middleware.RequireRole("admin", "operator")(handler),
//	)
//
// If no claims are present in the context, access is denied.
func RequireRole(roles ...string) middleware.Middleware {
	// Build lookup map for efficient role checks
	allowed := make(map[string]struct{}, len(roles))
	for _, r := range roles {
		allowed[r] = struct{}{}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

			// Extract claims from context
			claims, ok := GetJWTClaims(r.Context())
			if !ok {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}

			// Check role membership
			if _, ok := allowed[claims.Role]; !ok {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}

			// Authorized → continue
			next.ServeHTTP(w, r)
		})
	}
}
