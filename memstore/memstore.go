// memstore/memstore.go
//
// Package memstore provides a lightweight, generic, in-memory key–value store
// with optional time-to-live (TTL) based expiration.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// -----------------------------------------------------------------------------
// Overview
// -----------------------------------------------------------------------------
//
// This package implements a small, concurrency-safe, in-memory store intended
// for short-lived data such as:
//
//   - login sessions
//   - QR-based authentication handshakes
//   - temporary authorization grants
//   - non-critical caches
//
// Design goals:
//
//   - Generic (Go 1.18+ type parameters)
//   - Thread-safe (RWMutex)
//   - TTL-based automatic expiration
//   - Optional background cleanup
//   - Zero external dependencies
//
// This store is intentionally *not* persistent and *not* distributed.
// It is suitable only for single-process or single-node use.
//
// -----------------------------------------------------------------------------

package memstore

import (
	"context"
	"sync"
	"time"
)

// Store defines the minimal interface for an in-memory key–value store.
//
// Implementations are expected to be concurrency-safe.
type Store[T any] interface {
	Set(key string, value T)
	Get(key string) (T, bool)
	Delete(key string)
}

// entry represents a single stored value with optional expiration metadata.
type entry[T any] struct {
	expiresAt *time.Time // nil means no expiration
	value     T
}

// MemStore is a generic, in-memory key–value store with TTL support.
//
// Characteristics:
//   - All operations are thread-safe
//   - Each entry expires after a fixed TTL
//   - Expired entries are removed lazily on Get
//   - Additionally, a background cleanup goroutine periodically purges entries
type MemStore[T any] struct {
	ttl   time.Duration       // default time-to-live for entries
	mu    sync.RWMutex        // protects items
	ctx   context.Context     // lifecycle context for cleanup goroutine
	items map[string]entry[T] // underlying storage
}

// cleanup starts a background goroutine that periodically removes expired items.
//
// The cleanup interval is derived from the store TTL to keep overhead low.
// Cleanup stops automatically when the store context is cancelled.
func (s *MemStore[T]) cleanup() {
	ticker := time.NewTicker(s.ttl * 5)

	go func() {
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				now := time.Now().UTC()
				s.mu.Lock()
				for k, e := range s.items {
					if e.expiresAt != nil && now.After(*e.expiresAt) {
						delete(s.items, k)
					}
				}
				s.mu.Unlock()

			case <-s.ctx.Done():
				return
			}
		}
	}()
}

// NewMemStore creates a new MemStore with the given TTL.
//
// Parameters:
//   - ttl: default lifetime of entries
//
// The store immediately starts a background cleanup goroutine.
func NewMemStore[T any](ttl time.Duration) *MemStore[T] {
	store := &MemStore[T]{
		ttl:   ttl,
		ctx:   context.Background(),
		items: make(map[string]entry[T]),
	}

	store.cleanup()
	return store
}

// Set stores a value under the given key.
//
// The value will expire automatically after the store TTL.
func (s *MemStore[T]) Set(key string, value T) {
	s.mu.Lock()
	defer s.mu.Unlock()

	exp := time.Now().UTC().Add(s.ttl)
	s.items[key] = entry[T]{
		value:     value,
		expiresAt: &exp,
	}
}

// Get retrieves a value by key.
//
// Returns:
//   - (value, true)  if the entry exists and is not expired
//   - (zero, false)  otherwise
//
// Expired entries are removed immediately.
func (s *MemStore[T]) Get(key string) (T, bool) {
	s.mu.RLock()
	e, ok := s.items[key]
	s.mu.RUnlock()

	var zero T
	if !ok {
		return zero, false
	}

	if e.expiresAt != nil && time.Now().UTC().After(*e.expiresAt) {
		s.Delete(key)
		return zero, false
	}

	return e.value, true
}

// Delete removes an entry from the store immediately.
func (s *MemStore[T]) Delete(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, key)
}

// Close stops background cleanup.
//
// Note:
//   - Currently this uses a background context and therefore does nothing.
//   - If lifecycle management is required, the store should be constructed
//     with a cancellable context (e.g. context.WithCancel).
func (s *MemStore[T]) Close() {
	// placeholder for future context cancellation support
}
