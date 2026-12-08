-- ============================================================
-- schema_control_plain.sql
-- CONTROL GROUP for the experiments: the same synthetic records,
-- stored the conventional way (plaintext, no envelope encryption)
-- and deleted with a normal SQL DELETE.
--
-- deletion_log_plain mirrors deletion_log (record_id + time only, no PII)
-- so both paths do the same bookkeeping and Exp 3 measures only the
-- cost of key destruction.
-- ============================================================

CREATE TABLE IF NOT EXISTS personal_records_plain (
    record_id         UUID PRIMARY KEY,
    full_name         TEXT NOT NULL,
    email             TEXT NOT NULL,
    date_of_birth     DATE NOT NULL,
    address           TEXT NOT NULL,
    consent_status    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMP NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS deletion_log_plain (
    record_id         UUID PRIMARY KEY,
    deleted_at        TIMESTAMPTZ NOT NULL,
    logged_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_deletion_log_plain_deleted_at ON deletion_log_plain (deleted_at DESC);

COMMENT ON TABLE personal_records_plain IS
  'CONTROL GROUP: synthetic records in plaintext, deleted with SQL DELETE (experiment baseline).';
