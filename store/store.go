// store.go
//
// Package store defines the persistence layer abstraction for the auth service.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This package defines the database-facing boundary of the authentication
// service. It contains:
//
//   - A shared configuration structure for database backends
//   - Domain models (User, RefreshToken, JWTKey)
//   - The Store interface implemented by concrete backends (e.g. SQLite)
//
// Design goals:
//   - Database-agnostic (SQLite now, PostgreSQL / MariaDB later)
//   - Explicit lifecycle handling (Ping / Close)
//   - Strict separation of concerns:
//       * auth  → security & protocol logic
//       * store → persistence only
//   - Minimal but complete API for an auth service
//
// The Store interface is the *single* point where the auth layer touches
// persistence.
//
// -----------------------------------------------------------------------------

package store

import (
	"context"
	"time"
)

// Config defines how a store backend is configured.
//
// Fields:
//   - Driver:     Backend identifier (e.g. "sqlite", "postgres", "mariadb")
//   - DSN:        Database connection string
//   - Migrations: Optional path to SQL migration files
//
// The same config structure is shared by server and CLI tooling.
type Config struct {
	Driver     string `json:"driver"`     // sqlite, postgres, mariadb
	DSN        string `json:"dsn"`        // database connection string
	Migrations string `json:"migrations"` // path to migrations folder (optional)
}

// DefaultConfig returns a safe default configuration.
//
// Defaults:
//   - SQLite backend
//   - Local file-based database
//   - Foreign keys enabled
//   - No migrations path (can be set explicitly)
func DefaultConfig() Config {
	return Config{
		Driver:     "sqlite",
		DSN:        "file:data/auth.db?_foreign_keys=on",
		Migrations: "migrations",
	}
}

// Store defines the persistence interface for the auth service.
//
// Implementations of this interface are responsible for:
//   - Managing database connections
//   - Persisting and retrieving users
//   - Persisting and managing refresh tokens
//   - Persisting and managing JWT signing keys
//
// All methods are context-aware and must respect cancellation and deadlines.
type Store interface {

	// ------------------------------------------------------------
	// Health / lifecycle
	// ------------------------------------------------------------

	// Ping verifies that the underlying database connection is alive.
	Ping(ctx context.Context) error

	// Close releases all resources held by the store.
	Close() error

	// ------------------------------------------------------------
	// Users
	// ------------------------------------------------------------

	// GetUserByID returns a user by its stable technical identifier (UUID).
	GetUserByID(ctx context.Context, id string) (*User, error)

	// GetUserByUsername returns a user by username.
	GetUserByUsername(ctx context.Context, username string) (*User, error)

	// GetUserByEmail returns a user by email address.
	GetUserByEmail(ctx context.Context, email string) (*User, error)

	// CreateUser persists a new user.
	CreateUser(ctx context.Context, user *User) error

	// UpdateUser updates mutable fields of an existing user.
	UpdateUser(ctx context.Context, user *User) error

	// DeleteUser permanently removes a user by ID.
	DeleteUser(ctx context.Context, id string) error

	// UserCount returns the total number of users.
	UserCount(ctx context.Context) (int, error)

	// ListUsers returns all users.
	ListUsers(ctx context.Context) ([]User, error)

	// ------------------------------------------------------------
	// Refresh tokens
	// ------------------------------------------------------------

	// CreateRefreshToken persists a new refresh token.
	// Only hashed token material is stored.
	CreateRefreshToken(ctx context.Context, token *RefreshToken) error

	// GetRefreshTokenByID returns a refresh token by its ID.
	GetRefreshTokenByID(ctx context.Context, id string) (*RefreshToken, error)

	// GetRefreshTokenByHash returns a refresh token by its hash.
	// This is used during the refresh flow when a client presents
	// a plaintext refresh token.
	GetRefreshTokenByHash(ctx context.Context, hash string) (*RefreshToken, error)

	// UpdateRefreshToken updates mutable fields of a refresh token,
	// such as revocation status or last-used timestamp.
	UpdateRefreshToken(ctx context.Context, token *RefreshToken) error

	// RevokeRefreshToken immediately invalidates a refresh token by ID.
	RevokeRefreshToken(ctx context.Context, id string) error

	// RevokeAllRefreshTokens invalidates all refresh tokens belonging
	// to a specific user (e.g. on password change or account compromise).
	RevokeAllRefreshTokens(ctx context.Context, userID string) error

	// ------------------------------------------------------------
	// JWT signing keys (Key rotation support)
	// ------------------------------------------------------------

	// ListJWTKeys returns all persisted JWT signing keys.
	ListJWTKeys(ctx context.Context) ([]JWTKey, error)

	// GetActiveJWTKey returns the currently active signing key.
	GetActiveJWTKey(ctx context.Context) (*JWTKey, error)

	// GetJWTKeyByID returns a signing key by its ID ("kid").
	GetJWTKeyByID(ctx context.Context, id string) (*JWTKey, error)

	// InsertJWTKey persists a new signing key.
	InsertJWTKey(ctx context.Context, key *JWTKey) error

	// DeactivateJWTKey marks a signing key as inactive.
	DeactivateJWTKey(ctx context.Context, id string) error

	// DeleteExpiredJWTKeys removes keys that are past their expiration time.
	DeleteExpiredJWTKeys(ctx context.Context, before time.Time) error
}
