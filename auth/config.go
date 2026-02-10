// config.go
//
// Package auth contains authentication-related configuration and logic.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file defines a minimal configuration structure for the auth service.
//
// The SimpleConfig type is intentionally small and focused. It is suitable for:
//   - early bootstrapping
//   - CLI tools
//   - small services that only require persistence configuration
//
// More advanced setups (JWT, HTTP server, logging, etc.) can layer additional
// configuration structures on top of this.
//
// -----------------------------------------------------------------------------

package auth

import "github.com/bennof/gobfauthservice/store"

// SimpleConfig defines the minimal configuration required by the auth service.
//
// Fields:
//   - Store: database configuration used to initialize the persistence layer
//
// This structure is JSON-serializable and intended to be embedded into
// higher-level service configurations if needed.
type Config struct {
	Store   store.Config  `json:"store"`
	Service ServiceConfig `json:"service"`
}
