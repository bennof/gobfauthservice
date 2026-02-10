// auth/key_rotation.go
package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/bennof/gobfauthservice/store"
	"github.com/google/uuid"
)

type KeyRotationConfig struct {
	RotateAfter time.Duration // z.B. 24h
	RetainFor   time.Duration // z.B. 48h
}

type KeyRotator struct {
	Store *KeyStore
	Cfg   KeyRotationConfig
}

func NewKeyRotator(store *KeyStore, cfg KeyRotationConfig) *KeyRotator {
	return &KeyRotator{
		Store: store,
		Cfg:   cfg,
	}
}

func (r *KeyRotator) Rotate(ctx context.Context) error {
	now := time.Now().UTC()

	active, err := r.Store.ActiveKey()
	if err != nil && !errors.Is(err, ErrNoActiveKey) {
		return err
	}

	// No key yet or rotation due
	if active == nil || now.Sub(active.CreatedAt) >= r.Cfg.RotateAfter {
		if active != nil {
			if err := r.Store.Deactivate(ctx, active.ID); err != nil {
				return err
			}
		}

		key := store.JWTKey{
			ID:        uuid.NewString(),
			Secret:    generateSecret(),
			Active:    true,
			CreatedAt: now,
			ExpiresAt: now.Add(r.Cfg.RotateAfter + r.Cfg.RetainFor),
		}

		if err := r.Store.Insert(ctx, &key); err != nil {
			return err
		}
	}

	// Cleanup old keys
	cutoff := now.Add(-r.Cfg.RetainFor)
	return r.Store.DeleteExpired(ctx, cutoff)
}

func generateSecret() []byte {
	b := make([]byte, 64)
	_, _ = rand.Read(b)
	return b
}

func (r *KeyRotator) Run(ctx context.Context, interval time.Duration) error {
	// Initiale Rotation beim Start
	if err := r.Rotate(ctx); err != nil {
		return err
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			_ = r.Rotate(ctx) // bewusst kein Fatal → best effort
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
