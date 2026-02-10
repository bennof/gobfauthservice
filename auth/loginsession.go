// auth/loginsession.go
//
// Package auth implements authentication-related domain logic.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file implements short-lived login sessions used for *out-of-band*
// authentication flows, such as:
//
//   - QR-code based login
//   - Login approval on a secondary device
//   - Public / shared terminal authentication
//
// A login session represents a temporary handshake between:
//   1) an unauthenticated client (e.g. public terminal)
//   2) an authenticated user action (e.g. phone approval)
//
// Design goals:
//
//   - Very short-lived (minutes)
//   - In-memory only (no persistence)
//   - Explicit approval step
//   - Stateless HTTP endpoints on top
//
// Login sessions are NOT user sessions.
// They are single-purpose, one-time authorization bridges.
//
// -----------------------------------------------------------------------------

package auth

import (
	"errors"
	"time"

	"github.com/bennof/gobfauthservice/memstore"
	"github.com/google/uuid"
)

// -----------------------------------------------------------------------------
// Errors
// -----------------------------------------------------------------------------

var (
	// ErrSessionNotFound is returned when a session ID does not exist.
	ErrSessionNotFound = errors.New("login session not found")

	// ErrSessionExpired is reserved for future use when explicit expiry checks
	// are added at the session layer.
	ErrSessionExpired = errors.New("login session expired")

	// ErrNotApproved indicates that the session exists but has not yet been
	// approved by a user.
	ErrNotApproved = errors.New("login session not approved")
)

// -----------------------------------------------------------------------------
// Domain model
// -----------------------------------------------------------------------------

// LoginSession represents a short-lived authorization session.
//
// Lifecycle:
//   - Created without a user
//   - Approved by assigning a UserID
//   - Consumed exactly once
//
// Security properties:
//   - Random UUID identifier
//   - Explicit expiration timestamp
//   - Removed from store after successful use
type LoginSession struct {
	ID        string    // Session identifier (UUID)
	UserID    *string   // Approved user ID (nil until approved)
	ExpiresAt time.Time // Absolute expiration time (UTC)
	Approved  bool      // Reserved flag (currently implicit via UserID)
	CreatedAt time.Time // Creation timestamp (UTC)
}

// NewLoginSession creates a new login session with the given TTL.
func NewLoginSession(ttl time.Duration) *LoginSession {
	now := time.Now().UTC()

	return &LoginSession{
		ID:        uuid.NewString(),
		UserID:    nil,
		Approved:  false,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
}

// -----------------------------------------------------------------------------
// Manager interface
// -----------------------------------------------------------------------------

// LoginSessionManager abstracts login-session lifecycle management.
//
// This allows alternative implementations (e.g. Redis, clustered memory)
// without changing API or auth logic.
type LoginSessionManager interface {

	// CreateLoginSession creates a new login session and returns its ID.
	CreateLoginSession() string

	// GetUserFromSession returns the approved user ID and consumes the session.
	GetUserFromSession(sid string) (*string, error)

	// SetUserToSession approves a session by binding it to a user ID.
	SetUserToSession(sid string, uid string) (bool, error)

	// TestLoginSession checks whether a session exists and is approved.
	TestLoginSession(sid string) error
}

// -----------------------------------------------------------------------------
// In-memory implementation
// -----------------------------------------------------------------------------

// MemLoginSessionMgr is an in-memory LoginSessionManager implementation.
//
// Characteristics:
//   - Backed by memstore.MemStore
//   - Single-process only
//   - Automatically expires sessions
type MemLoginSessionMgr struct {
	ttl   time.Duration
	store memstore.Store[*LoginSession]
}

// NewMemLoginSessionMgr creates a new in-memory login session manager.
func NewMemLoginSessionMgr(ttl time.Duration) *MemLoginSessionMgr {
	return &MemLoginSessionMgr{
		ttl:   ttl,
		store: memstore.NewMemStore[*LoginSession](ttl),
	}
}

// CreateLoginSession allocates and stores a new login session.
func (m *MemLoginSessionMgr) CreateLoginSession() string {
	s := NewLoginSession(m.ttl)
	m.store.Set(s.ID, s)
	return s.ID
}

// TestLoginSession checks whether a session exists and has been approved.
//
// This is typically used for polling endpoints.
func (m *MemLoginSessionMgr) TestLoginSession(sid string) error {
	s, ok := m.store.Get(sid)
	if !ok {
		return ErrSessionNotFound
	}
	if s.UserID == nil {
		return ErrNotApproved
	}
	return nil
}

// GetUserFromSession returns the approved user ID and consumes the session.
//
// This ensures one-time usage semantics.
func (m *MemLoginSessionMgr) GetUserFromSession(sid string) (*string, error) {
	s, ok := m.store.Get(sid)
	if !ok {
		return nil, ErrSessionNotFound
	}
	if s.UserID == nil {
		return nil, ErrNotApproved
	}

	// Consume session
	m.store.Delete(sid)
	return s.UserID, nil
}

// SetUserToSession approves a login session by assigning a user ID.
//
// This is typically called after a successful login on a secondary device.
func (m *MemLoginSessionMgr) SetUserToSession(sid string, uid string) (bool, error) {
	s, ok := m.store.Get(sid)
	if !ok {
		return false, ErrSessionNotFound
	}

	s.UserID = &uid
	m.store.Set(s.ID, s)
	return true, nil
}
