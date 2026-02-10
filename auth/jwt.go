// jwt.go
//
// Package auth provides JWT-based authentication utilities.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file implements a small, explicit JWT (JSON Web Token) service for issuing
// and verifying short-lived access tokens.
//
// Design goals:
//
//   - Stateless authentication (no database lookups during verification)
//   - HMAC-SHA256 (HS256) signing
//   - Explicit issuer validation
//   - Short-lived access tokens only (no refresh-token logic here)
//   - Support for key rotation via `kid` (key ID)
//
// The service intentionally does NOT handle:
//   - Refresh tokens
//   - Token persistence
//   - Session state
//
// Those concerns are handled in other packages.
//
// -----------------------------------------------------------------------------
// Key Rotation Model
// -----------------------------------------------------------------------------
//
// JWTs are signed using one active key and verified against a key set.
//
//   - Exactly ONE key must be marked as Active
//   - All keys (active + inactive) are valid for verification
//   - The JWT header contains a `kid` identifying the signing key
//
// This allows seamless key rotation without breaking existing tokens.
//
// -----------------------------------------------------------------------------

package auth

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// JWTKey represents a single signing key.
//
// Fields:
//   - ID:     unique identifier written into the JWT header as `kid`
//   - Secret: HMAC secret used for signing and verification
//   - Active: whether this key is currently used for issuing new tokens
//
// Exactly one key SHOULD be active at any time.
type JWTKey struct {
	ID        string
	Secret    []byte
	Active    bool
	CreatedAt time.Time
	ExpiresAt time.Time
}

// JWTConfig defines the configuration for issuing and validating JWTs.
//
// Fields:
//   - Issuer: logical issuer identifier (e.g. service name or domain)
//   - TTL:    lifetime of issued access tokens
//   - Keys:   key set used for signing (active key) and verification
type JWTConfig struct {
	Issuer string
	TTL    time.Duration
	Keys   []JWTKey
}

// JWTClaims defines the custom JWT payload used by the auth service.
//
// Custom claims:
//   - sub  (UserID): technical user identifier
//   - role:          authorization role
//
// Embedded RegisteredClaims provide standard JWT fields such as:
//   - iss (issuer)
//   - iat (issued at)
//   - exp (expiration)
type JWTClaims struct {
	UserID string `json:"sub"`  // Subject / user identifier
	Role   string `json:"role"` // Authorization role

	jwt.RegisteredClaims
}

// JWTService issues and verifies JWT access tokens.
//
// The service is stateless and safe for concurrent use.
type JWTService struct {
	issuer string
	ttl    time.Duration
	keys   *KeyStore
}

// NewJWTService creates a new JWTService instance using the given configuration.
func NewJWTService(issuer string, ttl time.Duration, ks *KeyStore) *JWTService {
	return &JWTService{
		issuer: issuer,
		ttl:    ttl,
		keys:   ks,
	}
}

// Issue creates and signs a new JWT access token.
//
// Parameters:
//   - userID: technical user identifier
//   - role:   authorization role
//
// Behavior:
//   - Uses the currently active signing key
//   - Sets issuer, subject, issued-at, and expiration claims
//   - Embeds the signing key ID (`kid`) in the JWT header
func (s *JWTService) Issue(userID, role string) (string, error) {
	key, err := s.keys.ActiveKey()
	if err != nil {
		return "", err
	}

	now := time.Now().UTC()

	claims := JWTClaims{
		UserID: userID,
		Role:   role,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    s.issuer,
			Subject:   userID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(s.ttl)),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token.Header["kid"] = key.ID

	return token.SignedString(key.Secret)
}

// Verify parses and validates a JWT access token.
//
// Validation steps:
//   - Extracts `kid` from the JWT header
//   - Resolves the corresponding verification key
//   - Verifies the HMAC signature
//   - Validates issuer and expiration claims
//
// On success, the validated JWTClaims are returned.
func (s *JWTService) Verify(tokenString string) (*JWTClaims, error) {
	token, err := jwt.ParseWithClaims(
		tokenString,
		&JWTClaims{},
		func(t *jwt.Token) (any, error) {
			kid, ok := t.Header["kid"].(string)
			if !ok {
				return nil, errors.New("missing kid")
			}

			key, err := s.keys.KeyByID(kid)
			if err != nil {
				return nil, err
			}

			return key.Secret, nil
		},
		jwt.WithIssuer(s.issuer),
	)
	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(*JWTClaims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token")
	}

	return claims, nil
}
