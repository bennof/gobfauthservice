// sqlite/refresh_tokens.go
//
// Package sqlite provides a SQLite-backed implementation of refresh-token
// persistence for the authentication service.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file implements all refresh-token–related persistence methods defined
// by the store.Store interface.
//
// Responsibilities:
//   - Persist refresh tokens securely (hashed only)
//   - Retrieve refresh tokens by ID or by hash
//   - Update refresh token state (revoked, last-used timestamp, expiration)
//   - Revoke individual tokens or all tokens belonging to a user
//
// Security notes:
//   - Plaintext refresh tokens are NEVER stored
//   - Lookups are performed on hashed token values
//   - Revoked tokens remain in the database for auditability
//
// -----------------------------------------------------------------------------

package sqlite

import (
	"context"
	"database/sql"
	"errors"

	"github.com/bennof/gobfauthservice/store"
)

// ErrRefreshTokenNotFound is returned when a refresh token
// cannot be found or updated.
var ErrRefreshTokenNotFound = errors.New("refresh token not found")

// -----------------------------------------------------------------------------
// Create
// -----------------------------------------------------------------------------

// CreateRefreshToken persists a new refresh token.
//
// The RefreshToken object must already contain a hashed token value.
// The plaintext token must never be stored.
func (s *Store) CreateRefreshToken(ctx context.Context, t *store.RefreshToken) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO refresh_tokens (
			id,
			user_id,
			token_hash,
			expires_at,
			revoked,
			created_at,
			last_used_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`,
		t.ID,
		t.UserID,
		t.TokenHash,
		t.ExpiresAt,
		t.Revoked,
		t.CreatedAt,
		t.LastUsedAt,
	)
	return err
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

// GetRefreshTokenByID returns a refresh token identified by its ID.
func (s *Store) GetRefreshTokenByID(ctx context.Context, id string) (*store.RefreshToken, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id,
			user_id,
			token_hash,
			expires_at,
			revoked,
			created_at,
			last_used_at
		FROM refresh_tokens
		WHERE id = ?
	`, id)

	return scanRefreshToken(row)
}

// GetRefreshTokenByHash returns a refresh token identified by its hash.
//
// This lookup is used during the refresh flow after hashing the
// client-provided plaintext refresh token.
func (s *Store) GetRefreshTokenByHash(ctx context.Context, hash string) (*store.RefreshToken, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id,
			user_id,
			token_hash,
			expires_at,
			revoked,
			created_at,
			last_used_at
		FROM refresh_tokens
		WHERE token_hash = ?
	`, hash)

	return scanRefreshToken(row)
}

// -----------------------------------------------------------------------------
// Update
// -----------------------------------------------------------------------------

// UpdateRefreshToken updates mutable fields of an existing refresh token.
//
// Mutable fields include:
//   - token_hash (rotation)
//   - expires_at
//   - revoked
//   - last_used_at
func (s *Store) UpdateRefreshToken(ctx context.Context, t *store.RefreshToken) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE refresh_tokens
		SET
			token_hash = ?,
			expires_at = ?,
			revoked = ?,
			last_used_at = ?
		WHERE id = ?
	`,
		t.TokenHash,
		t.ExpiresAt,
		t.Revoked,
		t.LastUsedAt,
		t.ID,
	)
	if err != nil {
		return err
	}

	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrRefreshTokenNotFound
	}

	return nil
}

// -----------------------------------------------------------------------------
// Revoke
// -----------------------------------------------------------------------------

// RevokeRefreshToken immediately revokes a single refresh token by ID.
func (s *Store) RevokeRefreshToken(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE refresh_tokens
		SET revoked = 1
		WHERE id = ?
	`, id)
	if err != nil {
		return err
	}

	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrRefreshTokenNotFound
	}

	return nil
}

// RevokeAllRefreshTokens revokes all refresh tokens belonging to a user.
//
// This is typically used when:
//   - a user changes their password
//   - an account is compromised
func (s *Store) RevokeAllRefreshTokens(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE refresh_tokens
		SET revoked = 1
		WHERE user_id = ?
	`, userID)
	return err
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

// scanRefreshToken maps a single SQL row to a store.RefreshToken.
//
// sql.ErrNoRows is translated into ErrRefreshTokenNotFound.
func scanRefreshToken(row *sql.Row) (*store.RefreshToken, error) {
	var t store.RefreshToken
	err := row.Scan(
		&t.ID,
		&t.UserID,
		&t.TokenHash,
		&t.ExpiresAt,
		&t.Revoked,
		&t.CreatedAt,
		&t.LastUsedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRefreshTokenNotFound
	}
	if err != nil {
		return nil, err
	}

	return &t, nil
}
