// auth/keystore.go
//
// Package auth provides authentication and token-related domain logic.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This file implements the JWT KeyStore used by the auth layer.
//
// Responsibilities:
//   - Load persisted JWT signing keys from the store
//   - Select the active key for signing
//   - Provide lookup by key ID ("kid") for verification
//   - Perform key rotation and cleanup via explicit operations
//
// Design principles:
//   - Persistence is delegated to store.Store
//   - This layer contains NO SQL and NO crypto
//   - Safe for concurrent use
//   - Explicit and predictable behavior (no magic)
//
// -----------------------------------------------------------------------------

package auth

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/bennof/gobfauthservice/store"
)

var (
	ErrNoActiveKey = errors.New("no active JWT key available")
	ErrKeyNotFound = errors.New("jwt key not found")
)

// KeyStore provides access to persisted JWT signing keys.
//
// It maintains an in-memory cache for fast lookup while using the
// underlying store as the source of truth.
type KeyStore struct {
	store store.Store

	mu   sync.RWMutex
	keys map[string]store.JWTKey
}

// NewKeyStore creates a new KeyStore and loads all keys from persistence.
func NewKeyStore(ctx context.Context, s store.Store) (*KeyStore, error) {
	ks := &KeyStore{
		store: s,
		keys:  make(map[string]store.JWTKey),
	}

	if err := ks.Reload(ctx); err != nil {
		return nil, err
	}

	return ks, nil
}

// Reload refreshes the in-memory key cache from the persistent store.
func (ks *KeyStore) Reload(ctx context.Context) error {
	keys, err := ks.store.ListJWTKeys(ctx)
	if err != nil {
		return err
	}

	ks.mu.Lock()
	defer ks.mu.Unlock()

	ks.keys = make(map[string]store.JWTKey, len(keys))
	for _, k := range keys {
		ks.keys[k.ID] = k
	}

	return nil
}

// ActiveKey returns the currently active signing key.
func (ks *KeyStore) ActiveKey() (*store.JWTKey, error) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()

	for _, k := range ks.keys {
		if k.Active {
			return &k, nil
		}
	}

	return nil, ErrNoActiveKey
}

// KeyByID returns a key by its ID (kid).
func (ks *KeyStore) KeyByID(id string) (*store.JWTKey, error) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()

	k, ok := ks.keys[id]
	if !ok {
		return nil, ErrKeyNotFound
	}

	return &k, nil
}

// Insert adds a new key to persistence and updates the cache.
func (ks *KeyStore) Insert(ctx context.Context, k *store.JWTKey) error {
	if err := ks.store.InsertJWTKey(ctx, k); err != nil {
		return err
	}
	return ks.Reload(ctx)
}

// Deactivate marks a key inactive.
func (ks *KeyStore) Deactivate(ctx context.Context, id string) error {
	if err := ks.store.DeactivateJWTKey(ctx, id); err != nil {
		return err
	}
	return ks.Reload(ctx)
}

// DeleteExpired removes keys that are past their expiration time.
func (ks *KeyStore) DeleteExpired(ctx context.Context, before time.Time) error {
	if err := ks.store.DeleteExpiredJWTKeys(ctx, before); err != nil {
		return err
	}
	return ks.Reload(ctx)
}

// All returns all known keys (primarily for diagnostics or CLI use).
func (ks *KeyStore) All() []store.JWTKey {
	ks.mu.RLock()
	defer ks.mu.RUnlock()

	out := make([]store.JWTKey, 0, len(ks.keys))
	for _, k := range ks.keys {
		out = append(out, k)
	}
	return out
}
