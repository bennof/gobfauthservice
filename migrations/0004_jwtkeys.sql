-- 004_jwt_keys.sql
--
-- JWT signing keys
--
-- SPDX-License-Identifier: MIT
-- Copyright (c) 2026 Benjamin Benno Falkner
--
-- -----------------------------------------------------------------------------
-- Purpose
-- -----------------------------------------------------------------------------
--
-- This migration introduces persistent storage for JWT signing keys.
--
-- Although JWTs themselves are stateless, key lifecycle management is stateful
-- and MUST be persisted to:
--   - survive service restarts
--   - support safe key rotation
--   - allow verification of tokens signed with old keys
--
-- Exactly ONE key should be active at any time.
-- This invariant is enforced by application logic, not by the database.
--
-- -----------------------------------------------------------------------------
-- Table: jwt_keys
-- -----------------------------------------------------------------------------
--
-- Columns:
--   id          - stable key identifier, used as JWT "kid" header
--   secret      - raw HMAC secret material (binary)
--   active      - whether this key is currently used for signing
--   created_at  - creation timestamp (UTC, set by application)
--   expires_at  - absolute expiration timestamp (UTC)
--
-- Notes:
--   - secrets are stored as BLOBs
--   - expired keys may be deleted once no valid JWT can reference them
--   - no foreign keys are required
--
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS jwt_keys (
    id          TEXT PRIMARY KEY,
    secret      BLOB NOT NULL,
    active      BOOLEAN NOT NULL,
    created_at  TIMESTAMP NOT NULL,
    expires_at  TIMESTAMP NOT NULL
);

-- Helpful index for cleanup of expired keys
CREATE INDEX IF NOT EXISTS idx_jwt_keys_expires_at
    ON jwt_keys (expires_at);

-- Optional index to speed up lookup of active key
CREATE INDEX IF NOT EXISTS idx_jwt_keys_active
    ON jwt_keys (active);