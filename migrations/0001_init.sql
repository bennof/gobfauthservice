-- 001_schema_migrations.sql
--
-- Initial migration: schema version tracking
--
-- This table records which migrations have been applied to the database.
-- Timestamps are set explicitly by the application (UTC), not by the database.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    applied_at  TIMESTAMP NOT NULL
);