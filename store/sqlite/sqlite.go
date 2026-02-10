// sqlite/store.go
//
// Package sqlite provides a SQLite-backed implementation of the store.Store
// interface.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This package contains the concrete persistence implementation for SQLite,
// using the pure-Go driver from modernc.org/sqlite.
//
// Responsibilities:
//   - Open and validate a SQLite database connection
//   - Wrap *sql.DB into a store.Store implementation
//   - Provide lifecycle and health-check methods (Ping / Close)
//
// Higher-level concerns such as:
//   - migrations
//   - user management
//   - refresh token handling
//
// are implemented in separate files within this package.
//
// -----------------------------------------------------------------------------
// Design Notes
// -----------------------------------------------------------------------------
//
// - SQLite is used as the default backend for simplicity and portability
// - The Store struct is a thin wrapper around *sql.DB
// - All database access is done via database/sql
// - The implementation is intentionally minimal and explicit
//
// -----------------------------------------------------------------------------

package sqlite

import (
	"context"
	"database/sql"

	"github.com/bennof/gobfauthservice/store"
	_ "modernc.org/sqlite"
)

// Store is the SQLite-backed implementation of store.Store.
//
// It embeds a *sql.DB connection and implements all required
// persistence methods defined by the store.Store interface.
type Store struct {
	db *sql.DB
}

// OpenDB opens a SQLite database connection using the given DSN.
//
// The function:
//   - Opens the database using the "sqlite" driver
//   - Immediately pings the database to verify connectivity
//   - Closes the connection on failure
//
// It returns a ready-to-use *sql.DB instance.
func OpenDB(dsn string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}

	// Verify that the database connection is usable.
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}

	return db, nil
}

// NewStore wraps an existing *sql.DB connection into a SQLite store.
//
// This allows the factory to control database initialization
// (opening, migrations) before constructing the Store.
func NewStore(db *sql.DB) store.Store {
	return &Store{db: db}
}

// Close releases the underlying database resources.
//
// This should be called during service shutdown.
func (s *Store) Close() error {
	return s.db.Close()
}

// Ping verifies that the database connection is still alive.
//
// This method is typically used for health checks.
func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}
