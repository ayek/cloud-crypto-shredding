"""CONTROL GROUP: plaintext storage + conventional SQL DELETE"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from . import config
from .encryption import prepare_record
from .exceptions import RecordNotFoundError, SchemaMismatchError

_INSERT_SQL = (
    "INSERT INTO personal_records_plain "
    "(record_id, full_name, email, date_of_birth, address, consent_status, created_at) "
    "VALUES (%(record_id)s, %(full_name)s, %(email)s, %(date_of_birth)s, %(address)s, "
    "%(consent_status)s, %(created_at)s) ON CONFLICT (record_id) DO NOTHING"
)
_COLUMNS = ("record_id", "full_name", "email", "date_of_birth", "address", "consent_status", "created_at")

_checked = False


def ensure_control_schema(conn) -> None:
    global _checked
    if _checked:
        return
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('personal_records_plain') IS NOT NULL, "
                    "to_regclass('deletion_log_plain') IS NOT NULL")
        a, b = cur.fetchone()
    if not (a and b):
        raise SchemaMismatchError(
            "Control-group tables missing. Run docs/schema_control_plain.sql."
        )
    _checked = True


def _canonical(record_id: str) -> str:
    try:
        return str(uuid.UUID(str(record_id).strip()))
    except ValueError:
        raise ValueError(f"'{record_id}' is not a valid UUID.") from None


def insert_records(plaintext_records: list[dict], *, conn=None, chunk_size: int = 1000) -> dict:
    """Insert plaintext records and existing record_ids are skipped."""
    prepared, failed = [], []
    for r in plaintext_records:
        try:
            prepared.append(prepare_record(r))
        except (ValueError, KeyError) as exc:
            failed.append({"record_id": r.get("record_id"), "error": str(exc)})

    own = conn is None
    conn = conn or config.pg_connect()
    inserted = 0
    try:
        ensure_control_schema(conn)
        for i in range(0, len(prepared), chunk_size):
            chunk = prepared[i:i + chunk_size]
            with conn.transaction():
                with conn.cursor() as cur:
                    before = cur.execute("SELECT count(*) FROM personal_records_plain").fetchone()[0]
                    cur.executemany(_INSERT_SQL, chunk)
                    after = cur.execute("SELECT count(*) FROM personal_records_plain").fetchone()[0]
            inserted += after - before
    finally:
        if own:
            conn.close()
    return {"inserted": inserted, "skipped": len(prepared) - inserted, "failed": failed}


def get_record(record_id: str, *, conn=None) -> dict:
    """Plaintext row (no decryption needed -- that is the point)."""
    record_id = _canonical(record_id)
    own = conn is None
    conn = conn or config.pg_connect()
    try:
        with conn.cursor() as cur:
            cur.execute(f"SELECT record_id::text, {', '.join(_COLUMNS[1:])} "
                        "FROM personal_records_plain WHERE record_id = %s", (record_id,))
            row = cur.fetchone()
    finally:
        if own:
            conn.close()
    if row is None:
        raise RecordNotFoundError(record_id)
    d = dict(zip(_COLUMNS, row))
    d["date_of_birth"] = d["date_of_birth"].isoformat()
    d["created_at"] = d["created_at"].isoformat()
    return d


def sql_delete(record_id: str, *, conn=None, log: bool = True) -> dict:
    """SQL DELETE"""
    record_id = _canonical(record_id)
    own = conn is None
    conn = conn or config.pg_connect()
    try:
        deleted_at = datetime.now(timezone.utc)
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("DELETE FROM personal_records_plain WHERE record_id = %s", (record_id,))
                found = cur.rowcount == 1
                if found and log:
                    cur.execute("INSERT INTO deletion_log_plain (record_id, deleted_at) VALUES (%s, %s) "
                                "ON CONFLICT (record_id) DO NOTHING", (record_id, deleted_at))
    finally:
        if own:
            conn.close()
    return {"status": "deleted" if found else "not_found", "record_id": record_id,
            "deleted_at": deleted_at.isoformat(timespec="microseconds")}


def list_deleted(limit: int | None = None, *, conn=None) -> list[str]:
    """Delete record_ids from the table."""
    own = conn is None
    conn = conn or config.pg_connect()
    try:
        with conn.cursor() as cur:
            sql = "SELECT record_id::text FROM deletion_log_plain ORDER BY deleted_at"
            if limit:
                sql += f" LIMIT {int(limit)}"
            cur.execute(sql)
            return [r[0] for r in cur.fetchall()]
    finally:
        if own:
            conn.close()
