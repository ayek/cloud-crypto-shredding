-- ============================================================
-- schema_deletion_log.sql
-- Deletion log for the crypto-shredding delete process.
--
-- This table holds NO personal data: only pseudonymous identifiers
-- and timestamps.
-- ============================================================

CREATE TABLE IF NOT EXISTS deletion_log (
    record_id         UUID PRIMARY KEY,           -- the erased record
    dek_id            UUID NOT NULL,              -- its key's id
    deleted_at        TIMESTAMPTZ NOT NULL,       -- when the DEK deletion was confirmed
    audit_status      TEXT NOT NULL DEFAULT 'pending'
                      CHECK (audit_status IN ('pending', 'recorded')),
    audit_tx_hash     TEXT,                       -- local blockchain transaction
    audit_event_hash  TEXT,                       -- SHA-256(record_id|dek_id|deleted_at)
    audit_block       BIGINT,
    logged_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_deletion_log_deleted_at ON deletion_log (deleted_at DESC);
CREATE INDEX IF NOT EXISTS idx_deletion_log_pending ON deletion_log (audit_status)
    WHERE audit_status = 'pending';

COMMENT ON TABLE deletion_log IS
  'Crypto-shredding deletion log: one row per erased record. No PII. '
  'The DEK was destroyed before the personal_records row was deleted.';


CREATE TABLE IF NOT EXISTS deletion_log_archive (
    record_key        TEXT PRIMARY KEY,           -- SHA-256(record_id)
    dek_id            UUID NOT NULL,              -- kept so the event hash can still be recomputed
    deleted_at        TIMESTAMPTZ NOT NULL,
    audit_tx_hash     TEXT,
    audit_event_hash  TEXT,
    audit_block       BIGINT,
    archived_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
