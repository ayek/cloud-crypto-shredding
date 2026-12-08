"""Delete process"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from . import audit, config
from .decryption import fetch_dek_item
from .exceptions import (
    DekOwnershipMismatchError,
    RecordNotFoundError,
    SchemaMismatchError,
    ShredVerificationError,
)

_LOG_COLUMNS = ("record_id", "dek_id", "deleted_at", "audit_status",
                "audit_tx_hash", "audit_event_hash", "audit_block", "logged_at")
_LOG_SELECT = (
    "SELECT record_id::text, dek_id::text, deleted_at, audit_status, "
    "audit_tx_hash, audit_event_hash, audit_block, logged_at FROM deletion_log"
)

### Helpers
def _canonical(record_id: str) -> str:
    try:
        return str(uuid.UUID(str(record_id).strip()))
    except ValueError:
        raise ValueError(f"'{record_id}' is not a valid UUID.") from None


def _iso(ts) -> str:
    """Convert into UTC date & time"""
    return audit.normalise_timestamp(ts)


_log_checked = False


def ensure_deletion_log(conn) -> None:
    global _log_checked
    if _log_checked:
        return
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('deletion_log') IS NOT NULL")
        if not cur.fetchone()[0]:
            raise SchemaMismatchError(
                "Table deletion_log does not exist."
            )
    _log_checked = True


def _row_to_log(row) -> dict:
    d = dict(zip(_LOG_COLUMNS, row))
    d["deleted_at"] = _iso(d["deleted_at"])
    d["logged_at"] = d["logged_at"].isoformat() if d["logged_at"] else None
    return d


def get_deletion_log(record_id: str, *, conn=None) -> dict | None:
    """Get deletion_log entry of record_id"""
    record_id = _canonical(record_id)
    own = conn is None
    conn = conn or config.pg_connect()
    try:
        ensure_deletion_log(conn)
        with conn.cursor() as cur:
            cur.execute(_LOG_SELECT + " WHERE record_id = %s", (record_id,))
            row = cur.fetchone()
    finally:
        if own:
            conn.close()
    return _row_to_log(row) if row else None


def list_deletion_events(limit: int = 50, *, conn=None) -> list[dict]:
    """List recent deletions """
    own = conn is None
    conn = conn or config.pg_connect()
    try:
        ensure_deletion_log(conn)
        with conn.cursor() as cur:
            cur.execute(_LOG_SELECT + " ORDER BY deleted_at DESC LIMIT %s", (limit,))
            rows = cur.fetchall()
    finally:
        if own:
            conn.close()
    return [_row_to_log(r) for r in rows]


def lookup_dek_id(record_id: str, *, conn=None) -> str:
    """Find record by dek_id to check deletion_log if the record has already been shredded"""
    record_id = _canonical(record_id)
    own = conn is None
    conn = conn or config.pg_connect()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT dek_id::text FROM personal_records WHERE record_id = %s", (record_id,))
            row = cur.fetchone()
        if row:
            return row[0]
        log = get_deletion_log(record_id, conn=conn)
    finally:
        if own:
            conn.close()
    if log:
        return log["dek_id"]
    raise RecordNotFoundError(record_id)


def _delete_dek_item(dek_id: str, record_id: str) -> bool:
    """Delete the wrapped DEK"""
    try:
        config.dynamodb_client().delete_item(
            TableName=config.DEK_TABLE_NAME,
            Key={"dek_id": {"S": dek_id}},
            ConditionExpression="attribute_exists(dek_id) AND record_id = :rid",
            ExpressionAttributeValues={":rid": {"S": record_id}},
        )
        return True
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            raise
    item = fetch_dek_item(dek_id)
    if item is None:
        return False
    raise DekOwnershipMismatchError(
        f"DEK {dek_id} is linked to record {item['record_id']}, not {record_id}; refusing to delete."
    )


def _log_and_delete_row(conn, record_id: str, dek_id: str, deleted_at: str) -> bool:
    """Insert the deletion_log entry and delete row in transaction"""
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO deletion_log (record_id, dek_id, deleted_at) VALUES (%s, %s, %s) "
                "ON CONFLICT (record_id) DO NOTHING",
                (record_id, dek_id, deleted_at),
            )
            cur.execute("DELETE FROM personal_records WHERE record_id = %s", (record_id,))
            return cur.rowcount == 1


def _write_audit(conn, record_id: str, dek_id: str, deleted_at: str) -> tuple[dict | None, str | None]:
    """Blockchain audit write and stored in deletion_log"""
    try:
        res = audit.write_deletion_hash(record_id, dek_id, deleted_at)
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"
    with conn.transaction():
        conn.execute(
            "UPDATE deletion_log SET audit_status = 'recorded', audit_tx_hash = %s, "
            "audit_event_hash = %s, audit_block = %s WHERE record_id = %s",
            (res["tx_hash"], res["event_hash"], res["block_number"], record_id),
        )
    return res, None


### Public API
def crypto_shred(record_id: str, *, conn=None, write_audit: bool = True) -> dict:
    """Crypto-shreding process"""
    record_id = _canonical(record_id)
    own = conn is None
    conn = conn or config.pg_connect()
    try:
        ensure_deletion_log(conn)
        existing = get_deletion_log(record_id, conn=conn)
        with conn.cursor() as cur:
            cur.execute("SELECT dek_id::text FROM personal_records WHERE record_id = %s", (record_id,))
            row = cur.fetchone()

        if existing and row is None:
            result = {"status": "already_shredded", "record_id": record_id, "dek_id": existing["dek_id"],
                      "deleted_at": existing["deleted_at"], "dek_destroyed": True, "row_deleted": False,
                      "audit": None, "audit_error": None}
            if existing["audit_status"] == "recorded":
                result["audit"] = {"tx_hash": existing["audit_tx_hash"],
                                   "event_hash": existing["audit_event_hash"],
                                   "block_number": existing["audit_block"]}
            elif write_audit:
                result["audit"], result["audit_error"] = _write_audit(
                    conn, record_id, existing["dek_id"], existing["deleted_at"])
            return result
        if row is None:
            raise RecordNotFoundError(record_id)
        dek_id = row[0]

        # Step 2: destroy the key
        deleted_now = _delete_dek_item(dek_id, record_id)
        if fetch_dek_item(dek_id) is not None:
            raise ShredVerificationError(f"DEK {dek_id} still present after delete.")
        deleted_at = existing["deleted_at"] if existing else _iso(datetime.now(timezone.utc))

        # Step 3: log + remove
        row_deleted = _log_and_delete_row(conn, record_id, dek_id, deleted_at)

        result = {
            "status": "shredded" if deleted_now else "completed",
            "record_id": record_id,
            "dek_id": dek_id,
            "deleted_at": deleted_at,
            "dek_destroyed": True,
            "row_deleted": row_deleted,
            "audit": None,
            "audit_error": None,
        }
        # Step 4: blockchain audit trail
        if write_audit:
            result["audit"], result["audit_error"] = _write_audit(conn, record_id, dek_id, deleted_at)
        return result
    finally:
        if own:
            conn.close()


def crypto_shred_many(record_ids, **kwargs) -> list[dict]:
    """Shred several records"""
    results = []
    for rid in record_ids:
        try:
            results.append(crypto_shred(rid, **kwargs))
        except Exception as exc:
            results.append({"status": "error", "record_id": rid, "error": f"{type(exc).__name__}: {exc}"})
    return results


def retry_pending_audits(*, conn=None) -> dict:
    """Retry write blockchain entries"""
    own = conn is None
    conn = conn or config.pg_connect()
    written, failed = 0, 0
    try:
        ensure_deletion_log(conn)
        with conn.cursor() as cur:
            cur.execute("SELECT record_id::text, dek_id::text, deleted_at FROM deletion_log "
                        "WHERE audit_status = 'pending' ORDER BY deleted_at")
            pending = cur.fetchall()
        for rid, did, ts in pending:
            ts = _iso(ts)
            entry = None
            try:
                entry = audit.find_deletion_entry(rid)
            except Exception:
                pass
            if entry:  # already on-chain
                with conn.transaction():
                    conn.execute(
                        "UPDATE deletion_log SET audit_status = 'recorded', audit_tx_hash = %s, "
                        "audit_event_hash = %s, audit_block = %s WHERE record_id = %s",
                        (entry["tx_hash"], entry["event_hash"], entry["block_number"], rid))
                written += 1
                continue
            res, err = _write_audit(conn, rid, did, ts)
            if err:
                failed += 1
            else:
                written += 1
    finally:
        if own:
            conn.close()
    return {"written": written, "still_pending": failed}
