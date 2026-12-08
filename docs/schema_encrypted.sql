-- ============================================================
-- schema_encrypted.sql
-- Encrypted table design for Solution Development.
-- PII columns are now BYTEA (AES-256 ciphertext), replacing
-- the plaintext TEXT columns used in schema.sql during
-- Dataset Preparation validation.
-- ============================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";  -- for gen_random_uuid()

CREATE TABLE personal_records (
    record_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    full_name         BYTEA NOT NULL,
    email             BYTEA NOT NULL,
    date_of_birth     BYTEA NOT NULL,
    address           BYTEA NOT NULL,

    encryption_nonce  BYTEA NOT NULL,
    dek_id            UUID NOT NULL,
    consent_status    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMP NOT NULL DEFAULT now()
);

CREATE INDEX idx_personal_records_dek_id ON personal_records (dek_id);