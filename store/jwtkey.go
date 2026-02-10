// store/jwt_key.go
//
// Package store contains domain models and persistence-related abstractions.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file defines the persistent domain model for JWT signing keys.
//
// JWT keys are SECURITY-CRITICAL STATE.
// Although JWTs themselves are stateless, key lifecycle management is not.
// Therefore, keys MUST be persisted to survive restarts and enable safe
// key rotation without invalidating existing tokens.
//
// This model intentionally contains:
//   - NO cryptographic logic
//   - NO JWT-specific behavior
//
// It is a pure persistence/domain representation.
// All rotation and signing logic lives in the auth package.
//
// -----------------------------------------------------------------------------

package store

import "time"

// JWTKey represents a persisted JWT signing key.
//
// Semantics:
//   - Exactly ONE key must be Active at any time
//   - Active keys are used for signing new JWTs
//   - Inactive keys are retained for verification only
//   - Expired keys may be deleted once no issued tokens can reference them
type JWTKey struct {
	ID string // Stable key identifier (used as JWT "kid" header)

	Secret []byte // HMAC secret material (binary, NOT base64 encoded)

	Active bool // Whether this key is currently used for signing

	CreatedAt time.Time // Creation timestamp (UTC)

	// ExpiresAt defines when this key must no longer be accepted.
	// This must be strictly greater than the maximum JWT TTL
	// issued with this key.
	ExpiresAt time.Time
}
