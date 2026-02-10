// refresh.go
//
// Package auth contains authentication and token-related domain logic.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file implements refresh-token generation and verification logic.
//
// Refresh tokens are long-lived, stateful credentials used to obtain new
// short-lived access tokens (JWTs). Unlike JWTs, refresh tokens MUST be
// persisted server-side to allow revocation and session control.
//
// Key properties:
//   - Plaintext refresh tokens are NEVER stored
//   - Only deterministic SHA-256 digests are persisted
//   - Token verification is constant-time
//   - All timestamps are handled in UTC
//
// This package contains SECURITY LOGIC ONLY.
// Persistence is handled exclusively by the store package.
//
// -----------------------------------------------------------------------------

package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"
)

// RefreshConfig defines refresh-token behavior.
//
// Fields:
//   - TTL: Lifetime of a refresh token
type RefreshConfig struct {
	TTL time.Duration
}

// RefreshToken represents the domain-level refresh token.
//
// This type contains:
//   - Security-relevant metadata
//   - Deterministic token digest for database lookup
//
// It intentionally contains no database logic.
type RefreshToken struct {
	ID        string // Technical token identifier (UUID)
	UserID    string // Owning user identifier
	TokenHash string // Deterministic SHA-256 hex digest

	ExpiresAt time.Time // Absolute expiration time (UTC)
	Revoked   bool      // Revocation flag

	CreatedAt  time.Time  // Creation timestamp (UTC)
	LastUsedAt *time.Time // Timestamp of last successful use (optional)
}

// NewRefreshToken creates a new refresh token.
//
// Returns:
//   - *RefreshToken: token metadata and digest
//   - string:        plaintext token (ONCE, must be returned to the client)
//   - error
//
// The plaintext token must NEVER be persisted.
func NewRefreshToken(id, userID string, cfg RefreshConfig) (*RefreshToken, string, error) {
	// Generate cryptographically secure random token
	plain, err := generateToken()
	if err != nil {
		return nil, "", err
	}

	now := time.Now().UTC()

	rt := &RefreshToken{
		ID:         id,
		UserID:     userID,
		TokenHash:  HashRefreshToken(plain),
		ExpiresAt:  now.Add(cfg.TTL),
		Revoked:    false,
		CreatedAt:  now,
		LastUsedAt: nil,
	}

	return rt, plain, nil
}

// HashRefreshToken returns a deterministic SHA-256 digest of a plaintext token.
//
// This digest is suitable for database storage and lookup.
func HashRefreshToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// Verify validates a plaintext refresh token against the stored digest.
//
// Validation steps:
//   - token existence
//   - revocation status
//   - expiration check
//   - constant-time hash comparison
func (rt *RefreshToken) Verify(plain string) bool {
	if rt == nil || rt.Revoked {
		return false
	}
	if time.Now().UTC().After(rt.ExpiresAt) {
		return false
	}

	want := rt.TokenHash
	got := HashRefreshToken(plain)

	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// MarkUsed updates the last-used timestamp.
//
// This should be called after a successful refresh operation.
func (rt *RefreshToken) MarkUsed() {
	now := time.Now().UTC()
	rt.LastUsedAt = &now
}

// Revoke invalidates the refresh token immediately.
func (rt *RefreshToken) Revoke() {
	rt.Revoked = true
}

// generateToken creates a cryptographically secure random token.
//
// The returned value is URL-safe and suitable for transport
// in HTTP headers or JSON payloads.
func generateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", errors.New("failed to generate secure token")
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
