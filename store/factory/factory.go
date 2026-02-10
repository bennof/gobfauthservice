// factory.go
//
// Package factory is responsible for initializing concrete store
// implementations based on configuration.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// Summary
// -------
// - Selects the appropriate store backend (sqlite, later postgres/mariadb)
// - Applies default configuration values when none are provided
// - Opens the database connection
// - Runs schema migrations if configured
// - Returns a ready-to-use store.Store instance
//
// Design notes:
// - The factory isolates backend-specific setup logic
// - Callers (CLI, server) do not need to know about sql.DB
// - Migrations are optional and controlled purely by configuration
// - context.Context is accepted for future extensibility, even if
//   the current backends do not fully consume it yet

package factory

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bennof/gobfauthservice/store"
	"github.com/bennof/gobfauthservice/store/migrations"
	"github.com/bennof/gobfauthservice/store/sqlite"
)

// Open initializes and returns a Store based on the given configuration.
//
// Behavior:
// - If no configuration is provided, store.DefaultConfig() is used
// - The database driver is selected via cfg.Driver
// - The database connection is opened using cfg.DSN
// - If cfg.Migrations is set, all pending migrations are applied
//
// Example (CLI / server):
//
//	st, err := factory.Open(context.Background(), cfg.Store)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer st.Close()
func Open(ctx context.Context, cfg ...store.Config) (store.Store, error) {
	// Start with safe defaults
	c := store.DefaultConfig()
	if len(cfg) > 0 {
		c = cfg[0]
	}

	var (
		db  *sql.DB
		err error
	)

	// Select backend based on driver
	switch c.Driver {
	case "sqlite":
		if err := ensureSQLiteDir(c.DSN); err != nil {
			return nil, err
		}
		db, err = sqlite.OpenDB(c.DSN)

	default:
		return nil, fmt.Errorf("unsupported store driver: %s", c.Driver)
	}

	if err != nil {
		return nil, err
	}

	// Run migrations if a migrations path is configured
	if c.Migrations != "" {
		if err := migrations.Run(db, c.Migrations); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("migrations failed: %w", err)
		}
	}

	// Wrap the sql.DB in a concrete Store implementation
	return sqlite.NewStore(db), nil
}

func ensureSQLiteDir(dsn string) error {
	if !strings.HasPrefix(dsn, "file:") {
		return nil
	}

	path := strings.TrimPrefix(dsn, "file:")
	path = strings.Split(path, "?")[0]

	dir := filepath.Dir(path)
	if dir == "." {
		return nil
	}

	return os.MkdirAll(dir, 0755)
}
