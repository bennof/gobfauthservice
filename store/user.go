// user.go
//
// Package store contains domain models and persistence-related abstractions.
// This file defines the User domain model and password-related logic.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Benjamin Benno Falkner
//
// Summary
// -------
// - User is a database-agnostic representation of an authenticated account
// - Passwords are never stored in plaintext, only as bcrypt hashes
// - Timestamps are managed by the application (UTC)
//
// Design notes:
// - The User struct contains only domain-relevant fields
// - ID generation is handled in NewUser using UUIDs
// - Password hashing and verification are encapsulated in methods

package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// User represents an authenticated user account.
//
// This struct is intentionally database-agnostic and contains only
// fields that are relevant to authentication and authorization.
type User struct {
	ID           string    // Stable technical identifier (UUID)
	Username     string    // Unique username
	Email        string    // Unique email address
	Role         string    // Authorization role (e.g. user, admin)
	PasswordHash string    // bcrypt hash of the user's password
	Active       bool      // Whether the account is active
	CreatedAt    time.Time // Creation timestamp (UTC)
	UpdatedAt    time.Time // Last modification timestamp (UTC)
}

// NewUser creates a new user with a securely hashed password.
//
// - A new UUID is generated automatically
// - The password is hashed using bcrypt
// - CreatedAt and UpdatedAt are initialized to the current UTC time
//
// The returned user is active by default.
func NewUser(username, email, role, plainPassword string) (*User, error) {
	if plainPassword == "" {
		return nil, errors.New("password must not be empty")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(plainPassword), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()

	return &User{
		ID:           uuid.NewString(),
		Username:     username,
		Email:        email,
		Role:         role,
		PasswordHash: string(hash),
		Active:       true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}, nil
}

// CheckPassword verifies a plaintext password against the stored hash.
//
// Returns false if:
// - the user is nil
// - the user is inactive
// - the password does not match
func (u *User) CheckPassword(plainPassword string) bool {
	if u == nil || !u.Active {
		return false
	}
	return bcrypt.CompareHashAndPassword(
		[]byte(u.PasswordHash),
		[]byte(plainPassword),
	) == nil
}

// SetPassword replaces the user's password with a newly hashed one.
//
// - The password must not be empty
// - UpdatedAt is refreshed to the current UTC time
func (u *User) SetPassword(plainPassword string) error {
	if plainPassword == "" {
		return errors.New("password must not be empty")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(plainPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	u.PasswordHash = string(hash)
	u.UpdatedAt = time.Now().UTC()
	return nil
}
