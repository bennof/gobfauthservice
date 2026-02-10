// auth/service.go
//
// Package auth provides the high-level authentication service facade.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// AuthService is the central entry point for authentication-related operations.
//
// It wires together:
//   - persistent key storage
//   - JWT issuing and verification
//   - refresh-token lifecycle
//   - JWT key rotation
//
// This type is intended to be used by HTTP handlers, RPC endpoints, or CLIs.
// Lower-level components (JWTService, KeyStore, KeyRotator) remain reusable
// and testable in isolation.
//
// -----------------------------------------------------------------------------

package auth

import (
	"context"
	"errors"
	"time"

	"github.com/bennof/gobfauthservice/store"
	"github.com/google/uuid"
)

type Service struct {
	Store store.Store

	Keys    *KeyStore
	JWT     *JWTService
	Rotator *KeyRotator

	jwtTTL time.Duration

	refreshCfg RefreshConfig

	UseCookieAuth bool
}

type ServiceConfig struct {
	Issuer string `json:"store"`

	JWT struct {
		TTL time.Duration `json:"ttl"` // Access token lifetime
	} `json:"jwt"`

	Refresh struct {
		TTL time.Duration `json:"ttl"` // Refresh token lifetime
	} `json:"refresh"`

	KeyRotation struct {
		RotateAfter time.Duration `json:"retainAfter"`
		RetainFor   time.Duration `json:"retainFor"`
	} `json:"keyRotation"`

	UseCookieAuth bool `json:"useCookieAuth"`
}

// DefaultConfig returns a safe, production-ready default configuration.
//
// Defaults:
//   - Issuer: "go-bfauthservice"
//   - JWT TTL: 15 minutes
//   - Key rotation every 24 hours
//   - Key retention for 48 hours (allows zero-downtime rotation)
func DefaultConfig() ServiceConfig {
	var cfg ServiceConfig

	cfg.Issuer = "go-bfauthservice"

	cfg.JWT.TTL = 15 * time.Minute

	cfg.Refresh.TTL = 30 * 24 * time.Hour // 30 days

	cfg.KeyRotation.RotateAfter = 24 * time.Hour
	cfg.KeyRotation.RetainFor = 48 * time.Hour

	cfg.UseCookieAuth = false

	return cfg
}

func NewService(
	ctx context.Context,
	st store.Store,
	cfg ...ServiceConfig,
) (*Service, error) {

	// Start with defaults
	c := DefaultConfig()
	if len(cfg) > 0 {
		c = cfg[0]
	}

	// KeyStore
	ks, err := NewKeyStore(ctx, st)
	if err != nil {
		return nil, err
	}

	// Rotator
	rotator := NewKeyRotator(ks, KeyRotationConfig{
		RotateAfter: c.KeyRotation.RotateAfter,
		RetainFor:   c.KeyRotation.RetainFor,
	})

	// Ensure at least one active key exists
	if err := rotator.Rotate(ctx); err != nil {
		return nil, err
	}

	// JWT service
	jwtSvc := NewJWTService(
		c.Issuer,
		c.JWT.TTL,
		ks,
	)

	return &Service{
		Store:   st,
		Keys:    ks,
		JWT:     jwtSvc,
		Rotator: rotator,
		refreshCfg: RefreshConfig{
			TTL: c.Refresh.TTL,
		},
	}, nil
}

func (s *Service) RunKeyRotation(ctx context.Context, interval time.Duration) {
	go func() {
		_ = s.Rotator.Run(ctx, interval)
	}()
}

// ErrUnauthorized is returned for any invalid refresh attempt.
var ErrUnauthorized = errors.New("unauthorized")

// Refresh performs a full refresh-token rotation and access-token reissue.
//
// Flow:
//  1. Deterministic lookup by SHA-256 digest
//  2. Domain-level verification (expiry, revocation, constant-time check)
//  3. User validation
//  4. Refresh-token rotation (revoke old, create new)
//  5. JWT access-token issuance
//
// Input:
//   - ctx: request-scoped context
//   - plainRefreshToken: plaintext token from client
//
// Output:
//   - accessToken: new JWT access token
//   - refreshToken: new plaintext refresh token
func (s *Service) Refresh(
	ctx context.Context,
	plainRefreshToken string,
) (accessToken string, refreshToken string, err error) {

	// -----------------------------------------------------------------
	// 1. Lookup persisted refresh token by deterministic digest
	// -----------------------------------------------------------------

	digest := HashRefreshToken(plainRefreshToken)

	persisted, err := s.Store.GetRefreshTokenByHash(ctx, digest)
	if err != nil {
		return "", "", ErrUnauthorized
	}

	// -----------------------------------------------------------------
	// 2. Domain verification
	// -----------------------------------------------------------------

	rt := FromStoreRefreshToken(persisted)

	if !rt.Verify(plainRefreshToken) {
		return "", "", ErrUnauthorized
	}

	// -----------------------------------------------------------------
	// 3. Load and validate user
	// -----------------------------------------------------------------

	u, err := s.Store.GetUserByID(ctx, rt.UserID)
	if err != nil || !u.Active {
		return "", "", ErrUnauthorized
	}

	// -----------------------------------------------------------------
	// 4. Rotate refresh token
	// -----------------------------------------------------------------

	rt.Revoke()
	rt.MarkUsed()
	persisted = ToStoreRefreshToken(rt)

	if err := s.Store.UpdateRefreshToken(ctx, persisted); err != nil {
		return "", "", err
	}

	newRT, plain, err := NewRefreshToken(
		uuid.NewString(),
		rt.UserID,
		s.RefreshConfig(),
	)
	if err != nil {
		return "", "", err
	}

	if err := s.Store.CreateRefreshToken(ctx, toStoreRefreshToken(newRT)); err != nil {
		return "", "", err
	}

	// -----------------------------------------------------------------
	// 5. Issue new access token
	// -----------------------------------------------------------------

	access, err := s.JWT.Issue(u.ID, u.Role)
	if err != nil {
		return "", "", err
	}

	return access, plain, nil
}

// RefreshConfig exposes the refresh-token configuration.
func (s *Service) RefreshConfig() RefreshConfig {
	return RefreshConfig{
		TTL: 30 * 24 * time.Hour, // example default: 30 days
	}
}

// toStoreRefreshToken converts a domain refresh token into its persistence form.
func toStoreRefreshToken(rt *RefreshToken) *store.RefreshToken {
	return &store.RefreshToken{
		ID:         rt.ID,
		UserID:     rt.UserID,
		TokenHash:  rt.TokenHash,
		ExpiresAt:  rt.ExpiresAt,
		Revoked:    rt.Revoked,
		CreatedAt:  rt.CreatedAt,
		LastUsedAt: rt.LastUsedAt,
	}
}

var ErrInvalidCredentials = errors.New("invalid credentials")

// Login authenticates a user and issues an access + refresh token.
//
// Flow:
//   - Load user by username
//   - Verify password and active flag
//   - Issue JWT access token
//   - Create and persist refresh token
//
// Returns:
//   - access token (JWT)
//   - refresh token (plaintext, once)
//   - error
func (s *Service) Login(
	ctx context.Context,
	username string,
	password string,
) (accessToken string,
	refreshToken string,
	uid string,
	ttl time.Duration,
	err error) {

	// ------------------------------------------------------------
	// Load user
	// ------------------------------------------------------------

	u, err := s.Store.GetUserByUsername(ctx, username)
	if err != nil || !u.Active || !u.CheckPassword(password) {
		return "", "", "", 0, ErrInvalidCredentials
	}

	// ------------------------------------------------------------
	// Issue access token
	// ------------------------------------------------------------

	access, err := s.JWT.Issue(u.ID, u.Role)
	if err != nil {
		return "", "", "", 0, err
	}

	// ------------------------------------------------------------
	// Create refresh token
	// ------------------------------------------------------------

	rt, plain, err := NewRefreshToken(
		uuid.NewString(),
		u.ID,
		s.refreshCfg,
	)
	if err != nil {
		return "", "", "", 0, err
	}

	// Persist refresh token (digest only)
	if err := s.Store.CreateRefreshToken(ctx, (*store.RefreshToken)(rt)); err != nil {
		return "", "", "", 0, err
	}

	return access, plain, u.ID, s.JWT.ttl, nil
}

func (s *Service) GetTokensFromUserID(
	ctx context.Context,
	uid string,
) (
	accessToken string,
	refreshToken string,
	uid_ string,
	ttl time.Duration,
	err error,
) {
	u, err := s.Store.GetUserByID(ctx, uid)
	if err != nil || !u.Active {
		return "", "", "", 0, ErrInvalidCredentials
	}

	access, err := s.JWT.Issue(u.ID, u.Role)
	if err != nil {
		return "", "", "", 0, err
	}

	rt, plain, err := NewRefreshToken(
		uuid.NewString(),
		u.ID,
		s.refreshCfg,
	)
	if err != nil {
		return "", "", "", 0, err
	}

	// Persist refresh token (digest only)
	if err := s.Store.CreateRefreshToken(ctx, (*store.RefreshToken)(rt)); err != nil {
		return "", "", "", 0, err
	}

	return access, plain, uid, s.JWT.ttl, nil
}

func ToStoreRefreshToken(rt *RefreshToken) *store.RefreshToken {
	if rt == nil {
		return nil
	}

	return &store.RefreshToken{
		ID:         rt.ID,
		UserID:     rt.UserID,
		TokenHash:  rt.TokenHash,
		ExpiresAt:  rt.ExpiresAt,
		Revoked:    rt.Revoked,
		CreatedAt:  rt.CreatedAt,
		LastUsedAt: rt.LastUsedAt,
	}
}

func FromStoreRefreshToken(rt *store.RefreshToken) *RefreshToken {
	if rt == nil {
		return nil
	}

	return &RefreshToken{
		ID:         rt.ID,
		UserID:     rt.UserID,
		TokenHash:  rt.TokenHash,
		ExpiresAt:  rt.ExpiresAt,
		Revoked:    rt.Revoked,
		CreatedAt:  rt.CreatedAt,
		LastUsedAt: rt.LastUsedAt,
	}
}
