// refresh_token.go
//
// Package store contains persistence-layer data structures.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file defines the persistence representation of refresh tokens.
//
// IMPORTANT:
// ---------
// This type intentionally contains **NO security logic**.
// It is a pure data container that mirrors the database schema.
//
// All cryptographic operations such as:
//   - token generation
//   - hashing
//   - verification
//   - expiration checks
//
// are implemented exclusively in the auth package.
//
// -----------------------------------------------------------------------------
// Design Rationale
// -----------------------------------------------------------------------------
//
// Refresh tokens are STATEFUL and must be persisted to support:
//
//   - explicit revocation
//   - token rotation
//   - session invalidation
//   - multi-device login handling
//
// The store layer:
//   - stores only deterministic token digests
//   - does not know how tokens are generated
//   - does not validate tokens
//
// This strict separation prevents security logic from leaking
// into the persistence layer and keeps the architecture testable
// and maintainable.
//
// -----------------------------------------------------------------------------

package store

import "time"

// RefreshToken represents a persisted refresh token.
//
// Fields:
//
//   - ID:        Technical identifier of the refresh token (UUID)
//
//   - UserID:    Owning user identifier
//
//   - TokenHash: Deterministic SHA-256 hex digest of the plaintext token
//
//   - ExpiresAt: Absolute expiration timestamp (UTC)
//
//   - Revoked:   Indicates whether the token has been revoked
//
//   - CreatedAt:  Creation timestamp (UTC)
//
//   - LastUsedAt: Timestamp of the last successful use (optional)
//
// Note:
// - The plaintext refresh token is NEVER stored
// - TokenHash is used for database lookup only
// - All timestamps are managed by the application
type RefreshToken struct {
	ID        string
	UserID    string
	TokenHash string

	ExpiresAt time.Time
	Revoked   bool

	CreatedAt  time.Time
	LastUsedAt *time.Time
}
