// sqlite/users.go
//
// Package sqlite provides a SQLite-backed implementation of user persistence.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file contains the SQLite-specific implementation of all user-related
// persistence methods defined by the store.Store interface.
//
// Responsibilities:
//   - Create, read, update, delete users
//   - Map database rows to the domain-level store.User type
//   - Translate database-specific errors into domain-level errors
//
// Design notes:
//   - SQL is written explicitly for clarity and debuggability
//   - The implementation uses positional placeholders ("?"), compatible with SQLite
//   - All operations are context-aware
//   - The domain model (store.User) remains database-agnostic
//
// -----------------------------------------------------------------------------

package sqlite

import (
	"context"
	"database/sql"
	"errors"

	"github.com/bennof/gobfauthservice/store"
)

// ErrUserNotFound is returned when a user lookup or modification
// does not affect any rows.
var ErrUserNotFound = errors.New("user not found")

// -----------------------------------------------------------------------------
// Create
// -----------------------------------------------------------------------------

// CreateUser inserts a new user into the database.
//
// All fields of the user are expected to be fully initialized by the caller
// (including ID, password hash, and timestamps).
func (s *Store) CreateUser(ctx context.Context, u *store.User) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO users (
			id,
			username,
			email,
			role,
			password_hash,
			active,
			created_at,
			updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`,
		u.ID,
		u.Username,
		u.Email,
		u.Role,
		u.PasswordHash,
		u.Active,
		u.CreatedAt,
		u.UpdatedAt,
	)

	return err
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

// GetUserByUsername returns a user identified by its username.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (*store.User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id,
			username,
			email,
			role,
			password_hash,
			active,
			created_at,
			updated_at
		FROM users
		WHERE username = ?
	`, username)

	return scanUser(row)
}

// GetUserByID returns a user identified by its UUID.
func (s *Store) GetUserByID(ctx context.Context, id string) (*store.User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id,
			username,
			email,
			role,
			password_hash,
			active,
			created_at,
			updated_at
		FROM users
		WHERE id = ?
	`, id)

	return scanUser(row)
}

// GetUserByEmail returns a user identified by its email address.
func (s *Store) GetUserByEmail(ctx context.Context, email string) (*store.User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id,
			username,
			email,
			role,
			password_hash,
			active,
			created_at,
			updated_at
		FROM users
		WHERE email = ?
	`, email)

	return scanUser(row)
}

// ListUsers returns all users ordered by creation time.
func (s *Store) ListUsers(ctx context.Context) ([]store.User, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			id,
			username,
			email,
			role,
			password_hash,
			active,
			created_at,
			updated_at
		FROM users
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []store.User

	for rows.Next() {
		var u store.User
		if err := rows.Scan(
			&u.ID,
			&u.Username,
			&u.Email,
			&u.Role,
			&u.PasswordHash,
			&u.Active,
			&u.CreatedAt,
			&u.UpdatedAt,
		); err != nil {
			return nil, err
		}
		users = append(users, u)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	return users, nil
}

// scanUser maps a single SQL row to a store.User instance.
//
// It converts sql.ErrNoRows into ErrUserNotFound.
func scanUser(row *sql.Row) (*store.User, error) {
	var u store.User
	err := row.Scan(
		&u.ID,
		&u.Username,
		&u.Email,
		&u.Role,
		&u.PasswordHash,
		&u.Active,
		&u.CreatedAt,
		&u.UpdatedAt,
	)

	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}

	return &u, nil
}

// -----------------------------------------------------------------------------
// Update
// -----------------------------------------------------------------------------

// UpdateUser updates all mutable fields of an existing user.
//
// The user is identified by its ID.
// UpdatedAt must be set by the caller.
func (s *Store) UpdateUser(ctx context.Context, u *store.User) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE users
		SET
			username = ?,
			email = ?,
			role = ?,
			password_hash = ?,
			active = ?,
			updated_at = ?
		WHERE id = ?
	`,
		u.Username,
		u.Email,
		u.Role,
		u.PasswordHash,
		u.Active,
		u.UpdatedAt,
		u.ID,
	)
	if err != nil {
		return err
	}

	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrUserNotFound
	}

	return nil
}

// -----------------------------------------------------------------------------
// Delete
// -----------------------------------------------------------------------------

// DeleteUser permanently removes a user by ID.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM users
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
		return ErrUserNotFound
	}

	return nil
}

// -----------------------------------------------------------------------------
// Misc
// -----------------------------------------------------------------------------

// UserCount returns the total number of users in the database.
func (s *Store) UserCount(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM users
	`).Scan(&count)
	if err != nil {
		return 0, err
	}

	return count, nil
}
