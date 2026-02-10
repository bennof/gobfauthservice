// sqlite/jwt_keys.go
//
// Package sqlite provides the SQLite-backed persistence layer for the auth service.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file implements persistent storage for JWT signing keys using SQLite.
//
// Design goals:
//   - Survive process restarts and crashes
//   - Enable safe JWT key rotation (old keys remain verifiable)
//   - Keep signing logic out of the persistence layer
//
// Notes:
//   - Secrets are stored as raw bytes (BLOB)
//   - Exactly ONE key should be active at any time (enforced by application logic)
//   - SQLite does not enforce this invariant; the service must
//
// -----------------------------------------------------------------------------

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/bennof/gobfauthservice/store"
)

var ErrJWTKeyNotFound = errors.New("jwt key not found")

// ListJWTKeys returns all stored JWT keys.
func (s *Store) ListJWTKeys(ctx context.Context) ([]store.JWTKey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			id,
			secret,
			active,
			created_at,
			expires_at
		FROM jwt_keys
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var keys []store.JWTKey
	for rows.Next() {
		var k store.JWTKey
		if err := rows.Scan(
			&k.ID,
			&k.Secret,
			&k.Active,
			&k.CreatedAt,
			&k.ExpiresAt,
		); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	return keys, nil
}

// GetActiveJWTKey returns the currently active signing key.
func (s *Store) GetActiveJWTKey(ctx context.Context) (*store.JWTKey, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id,
			secret,
			active,
			created_at,
			expires_at
		FROM jwt_keys
		WHERE active = 1
		LIMIT 1
	`)

	var k store.JWTKey
	err := row.Scan(
		&k.ID,
		&k.Secret,
		&k.Active,
		&k.CreatedAt,
		&k.ExpiresAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrJWTKeyNotFound
	}
	if err != nil {
		return nil, err
	}

	return &k, nil
}

// GetJWTKeyByID returns a JWT key by its ID.
func (s *Store) GetJWTKeyByID(ctx context.Context, id string) (*store.JWTKey, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id,
			secret,
			active,
			created_at,
			expires_at
		FROM jwt_keys
		WHERE id = ?
	`, id)

	var k store.JWTKey
	err := row.Scan(
		&k.ID,
		&k.Secret,
		&k.Active,
		&k.CreatedAt,
		&k.ExpiresAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrJWTKeyNotFound
	}
	if err != nil {
		return nil, err
	}

	return &k, nil
}

// InsertJWTKey persists a new JWT key.
func (s *Store) InsertJWTKey(ctx context.Context, k *store.JWTKey) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO jwt_keys (
			id,
			secret,
			active,
			created_at,
			expires_at
		)
		VALUES (?, ?, ?, ?, ?)
	`,
		k.ID,
		k.Secret,
		k.Active,
		k.CreatedAt,
		k.ExpiresAt,
	)
	return err
}

// DeactivateJWTKey marks a key as inactive.
func (s *Store) DeactivateJWTKey(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE jwt_keys
		SET active = 0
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
		return ErrJWTKeyNotFound
	}

	return nil
}

// DeleteExpiredJWTKeys removes keys that are past their expiration time.
func (s *Store) DeleteExpiredJWTKeys(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM jwt_keys
		WHERE expires_at < ?
	`, before)
	return err
}
