// db.go
//
// This file contains CLI commands related to configuration initialization
// and database setup. Since this is a CLI tool, the functions are intentionally
// verbose and provide clear, explicit steps instead of compact abstractions.
//
// Responsibilities:
// - init-config: create a default configuration file
// - init-db:     open the database and ensure it is reachable (and migrated)
//
// Notes:
// - context.Background() is used because this is a CLI program
// - CFG.Get() returns a mutable reference to the config
// - Flag values are pointers and MUST be dereferenced

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/bennof/gobfwebservice/logging"
	"github.com/bennof/gobfwebservice/middleware"
	"github.com/bennof/gobfwebservice/server"
	"github.com/bennof/gobfwebservice/templates"
	"github.com/bennof/gobfauthservice/api"
	"github.com/bennof/gobfauthservice/auth"
	"github.com/bennof/gobfauthservice/store"
	"github.com/bennof/gobfauthservice/store/factory"
)

// runInitConfig creates a default configuration file on disk.
//
// Example:
//
//	auth-cli init-config -out config.json
func runInitConfig(args []string) {
	fs := flag.NewFlagSet("init-config", flag.ExitOnError)
	cfgPath := fs.String("out", "config.json", "output config file")
	fs.Parse(args)

	fmt.Println("Initializing default configuration...")

	// Obtain a mutable reference to the internal config
	cfg := CFG.Get()

	// Set default store configuration
	cfg.Auth.Store = store.DefaultConfig()
	cfg.Auth.Service = auth.DefaultConfig()
	cfg.Server = server.ServerConfig{
		Host:         "localhost",
		Port:         8080,
		ReadTimeout:  10,
		WriteTimeout: 10,
	}
	cfg.TemplateFolder = templates.DefaultTemplateSetConfig("templates")
	cfg.AuthApi = api.DefaultAuthApiHandlerConfig()
	cfg.ErrorTemplate = "error.html"
	cfg.Log = logging.DefaultConfig()
	cfg.Cors = middleware.DefaultCORSConfig()
	cfg.Rates = middleware.DefaultRateLimitConfig()
	// Persist configuration to disk
	if err := CFG.SaveAs(*cfgPath); err != nil {
		fatal(err)
	}

	fmt.Printf("Configuration written to %s\n", *cfgPath)
}

// runInitDB initializes the database by opening it via the store factory.
//
// This implicitly verifies:
// - configuration can be loaded
// - database connection works
// - migrations (if factory supports them) can be applied
//
// Example:
//
//	auth-cli init-db -config config.json
func runInitDB(args []string) {
	fs := flag.NewFlagSet("init-db", flag.ExitOnError)
	cfgPath := fs.String("config", "config.json", "config file")
	fs.Parse(args)

	fmt.Printf("Loading configuration from %s...\n", *cfgPath)

	// Load configuration from file
	if err := CFG.Load(*cfgPath); err != nil {
		fatal(err)
	}

	cfg := CFG.Get()

	fmt.Println("Opening database connection...")

	// Create folder
	if cfg.Auth.Store.Driver == "sqlite" {
		path, err := sqlitePathFromDSN(cfg.Auth.Store.DSN)
		if err != nil {
			fatal(err)
		}
		err = os.MkdirAll(filepath.Dir(path), 0755)
		if err != nil {
			fatal(err)
		}
	}
	// Open store (and implicitly the database)
	st, err := factory.Open(context.Background(), cfg.Auth.Store)
	if err != nil {
		fatal(err)
	}
	defer st.Close()

	// Explicit ping for clarity and diagnostics
	fmt.Println("Pinging database...")
	if err := st.Ping(context.Background()); err != nil {
		fatal(err)
	}

	fmt.Println("Database initialized successfully.")
}

func sqlitePathFromDSN(dsn string) (string, error) {
	// "file:" entfernen
	if !strings.HasPrefix(dsn, "file:") {
		return "", errors.New("not a sqlite file dsn")
	}

	raw := strings.TrimPrefix(dsn, "file:")

	// Query abschneiden
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}

	// URL-decode (für %20 etc.)
	p, err := url.PathUnescape(raw)
	if err != nil {
		return "", err
	}

	return filepath.Clean(p), nil
}
