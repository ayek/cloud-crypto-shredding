"""Envelope encryption"""

from __future__ import annotations

import argparse
import csv
import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from pathlib import Path

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config
from .exceptions import RecordAlreadyExistsError, SchemaMismatchError

PII_FIELDS = ("full_name", "email", "date_of_birth", "address")
NONCE_SIZE = 12
DEK_KEY_SPEC = "AES_256"

_INSERT_SQL = (
    "INSERT INTO personal_records "
    "(record_id, full_name, email, date_of_birth, address, "
    " encryption_nonce, dek_id, consent_status, created_at) "
    "VALUES (%(record_id)s, %(full_name)s, %(email)s, %(date_of_birth)s, "
    "%(address)s, %(encryption_nonce)s, %(dek_id)s, %(consent_status)s, %(created_at)s)"
)

### Crypto helpers (shared with decryption.py)
def derive_field_nonce(base_nonce: bytes, field_index: int) -> bytes:
    """Per-field nonce = base_nonce XOR field_index """
    if len(base_nonce) != NONCE_SIZE:
        raise ValueError(f"Base nonce must be {NONCE_SIZE} bytes.")
    offset = field_index.to_bytes(NONCE_SIZE, "big")
    return bytes(a ^ b for a, b in zip(base_nonce, offset))


def field_aad(record_id: str, field_name: str) -> bytes:
    """Associated data binding a ciphertext"""
    return f"{record_id}|{field_name}".encode("utf-8")


def kms_encryption_context(record_id: str, dek_id: str) -> dict:
    return {"record_id": record_id, "dek_id": dek_id}


def wipe(buffer: bytearray | None) -> None:
    """Overwrite a mutable key buffer with zeros"""
    if buffer is not None:
        buffer[:] = b"\x00" * len(buffer)


def _generate_data_key(record_id: str, dek_id: str) -> tuple[bytearray, bytes]:
    """Generate data key and return"""
    response = config.kms_client().generate_data_key(
        KeyId=config.KMS_KEY_ALIAS,
        KeySpec=DEK_KEY_SPEC,
        EncryptionContext=kms_encryption_context(record_id, dek_id),
    )
    plaintext_dek = bytearray(response.pop("Plaintext"))
    wrapped_dek = response["CiphertextBlob"]
    del response
    return plaintext_dek, wrapped_dek


def _encrypt_fields(dek: bytearray, record_id: str, plaintext: dict) -> tuple[dict, bytes]:
    """Encrypt every PII field"""
    base_nonce = os.urandom(NONCE_SIZE)
    aead = AESGCM(dek)
    try:
        ciphertexts = {
            name: aead.encrypt(
                derive_field_nonce(base_nonce, i),
                plaintext[name].encode("utf-8"),
                field_aad(record_id, name),
            )
            for i, name in enumerate(PII_FIELDS)
        }
    finally:
        del aead
    return ciphertexts, base_nonce


### Input handling
def _to_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    if value is None or value == "":
        return True  # schema default
    text = str(value).strip().lower()
    if text in ("true", "t", "1", "yes", "y"):
        return True
    if text in ("false", "f", "0", "no", "n"):
        return False
    raise ValueError(f"consent_status must be boolean-like, got {value!r}")


def _to_timestamp(value) -> datetime:
    if value in (None, ""):
        return datetime.now(timezone.utc).replace(tzinfo=None)
    dt = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt  # assume already UTC
    # created_at is TIMESTAMP
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def prepare_record(record: dict) -> dict:
    """Validate and normalise a plaintext record"""
    missing = [f for f in PII_FIELDS if not str(record.get(f) or "").strip()]
    if missing:
        raise ValueError(f"Record is missing PII field(s): {', '.join(missing)}")

    record_id = str(uuid.UUID(str(record["record_id"]))) if record.get("record_id") else str(uuid.uuid4())

    dob = record["date_of_birth"]
    dob_text = dob.isoformat() if isinstance(dob, date) else str(dob).strip()
    date.fromisoformat(dob_text)  # raises ValueError if not YYYY-MM-DD

    email = str(record["email"]).strip()
    if "@" not in email:
        raise ValueError(f"Invalid email for record {record_id}.")

    return {
        "record_id": record_id,
        "full_name": str(record["full_name"]).strip(),
        "email": email,
        "date_of_birth": dob_text,
        "address": str(record["address"]).strip(),
        "consent_status": _to_bool(record.get("consent_status")),
        "created_at": _to_timestamp(record.get("created_at")),
    }


### Storage helpers
_schema_checked = False

def ensure_encrypted_schema(conn) -> None:
    """Verify if personal_records is still the plaintext"""
    global _schema_checked
    if _schema_checked:
        return
    with conn.cursor() as cur:
        cur.execute(
            "SELECT column_name, data_type FROM information_schema.columns "
            "WHERE table_name = %s AND table_schema = current_schema()",
            (config.PG_TABLE_NAME,),
        )
        columns = dict(cur.fetchall())
    if not columns:
        raise SchemaMismatchError(
            "Table personal_records does not exist. Run schema_encrypted.sql first."
        )
    wrong = [f for f in PII_FIELDS if columns.get(f) != "bytea"]
    if wrong or "encryption_nonce" not in columns:
        raise SchemaMismatchError(
            "personal_records is not the encrypted schema (PII columns must be BYTEA and "
            "encryption_nonce must exist). If the plaintext table from schema.sql is still "
            "loaded, drop it and apply schema_encrypted.sql."
        )
    _schema_checked = True


def _dek_item(dek_id: str, wrapped_dek: bytes, record_id: str) -> dict:
    return {
        "dek_id": {"S": dek_id},
        "wrapped_dek": {"B": wrapped_dek},
        "record_id": {"S": record_id},
        "created_at": {"S": datetime.now(timezone.utc).isoformat()},
    }

def _put_wrapped_dek(dek_id: str, wrapped_dek: bytes, record_id: str) -> None:
    config.dynamodb_client().put_item(
        TableName=config.DEK_TABLE_NAME,
        Item=_dek_item(dek_id, wrapped_dek, record_id),
        ConditionExpression="attribute_not_exists(dek_id)",
    )


def _delete_wrapped_deks_quietly(dek_ids) -> None:
    """Delete deks by dek_id"""
    for dek_id in dek_ids:
        try:
            config.dynamodb_client().delete_item(
                TableName=config.DEK_TABLE_NAME, Key={"dek_id": {"S": dek_id}}
            )
        except ClientError:
            pass

def _existing_record_ids(conn, record_ids: list[str]) -> set[str]:
    """Check if record_ids already used"""
    if not record_ids:
        return set()
    with conn.cursor() as cur:
        cur.execute(
            "SELECT record_id::text FROM personal_records WHERE record_id = ANY(%s::uuid[])",
            (record_ids,),
        )
        found = {row[0] for row in cur.fetchall()}
        cur.execute("SELECT to_regclass('deletion_log') IS NOT NULL")
        if cur.fetchone()[0]:
            cur.execute(
                "SELECT record_id::text FROM deletion_log WHERE record_id = ANY(%s::uuid[])",
                (record_ids,),
            )
            found |= {row[0] for row in cur.fetchall()}
        return found


def _encrypt_one(prepared: dict) -> tuple[dict, bytes]:
    """Encrypt (KMS + AES) for one record and return"""
    record_id = prepared["record_id"]
    dek_id = str(uuid.uuid4())
    plaintext_dek = None
    try:
        plaintext_dek, wrapped_dek = _generate_data_key(record_id, dek_id)
        ciphertexts, base_nonce = _encrypt_fields(plaintext_dek, record_id, prepared)
    finally:
        wipe(plaintext_dek)
        del plaintext_dek

    row = {
        "record_id": record_id,
        **ciphertexts,
        "encryption_nonce": base_nonce,
        "dek_id": dek_id,
        "consent_status": prepared["consent_status"],
        "created_at": prepared["created_at"],
    }
    return row, wrapped_dek


### Public API
def encrypt_and_insert_record(plaintext_record: dict, *, conn=None) -> dict:
    """Encrypt one plaintext record and store"""
    prepared = prepare_record(plaintext_record)
    own_conn = conn is None
    conn = conn or config.pg_connect()
    try:
        ensure_encrypted_schema(conn)
        if _existing_record_ids(conn, [prepared["record_id"]]):
            raise RecordAlreadyExistsError(prepared["record_id"])

        row, wrapped_dek = _encrypt_one(prepared)

        dek_written = False
        try:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(_INSERT_SQL, row)
                _put_wrapped_dek(row["dek_id"], wrapped_dek, row["record_id"])
                dek_written = True
        except Exception:
            if dek_written:
                _delete_wrapped_deks_quietly([row["dek_id"]])
            raise
        return {"record_id": row["record_id"], "dek_id": row["dek_id"]}
    finally:
        if own_conn:
            conn.close()


def encrypt_and_insert_records(
    plaintext_records: list[dict],
    *,
    conn=None,
    chunk_size: int = 100,
    max_workers: int = 8,
    skip_existing: bool = True,
    progress=None,
) -> dict:
    """Batch version for loading the synthetic dataset"""
    result = {"inserted": [], "skipped": [], "failed": []}

    prepared, seen = [], set()
    for raw in plaintext_records:
        try:
            p = prepare_record(raw)
        except (ValueError, KeyError) as exc:
            result["failed"].append({"record_id": raw.get("record_id"), "error": str(exc)})
            continue
        if p["record_id"] in seen:
            result["failed"].append({"record_id": p["record_id"], "error": "duplicate record_id in input"})
            continue
        seen.add(p["record_id"])
        prepared.append(p)

    own_conn = conn is None
    conn = conn or config.pg_connect()
    try:
        ensure_encrypted_schema(conn)
        existing = _existing_record_ids(conn, [p["record_id"] for p in prepared])
        if existing and not skip_existing:
            raise RecordAlreadyExistsError(sorted(existing)[0])
        result["skipped"] = sorted(existing)
        todo = [p for p in prepared if p["record_id"] not in existing]

        ddb = config.dynamodb_client()
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            for start in range(0, len(todo), chunk_size):
                chunk = todo[start:start + chunk_size]
                encrypted = []
                for p, fut in [(p, pool.submit(_encrypt_one, p)) for p in chunk]:
                    try:
                        encrypted.append(fut.result())
                    except Exception as exc:  # KMS error for this record only
                        result["failed"].append({"record_id": p["record_id"], "error": str(exc)})
                if not encrypted:
                    continue

                written: list[str] = []
                try:
                    with conn.transaction():
                        with conn.cursor() as cur:
                            cur.executemany(_INSERT_SQL, [row for row, _ in encrypted])
                        for i in range(0, len(encrypted), 25):  # BatchWriteItem limit
                            batch = encrypted[i:i + 25]
                            _batch_put(ddb, [(r["dek_id"], w, r["record_id"]) for r, w in batch])
                            written.extend(r["dek_id"] for r, _ in batch)
                except Exception as exc:
                    _delete_wrapped_deks_quietly(written)
                    for row, _ in encrypted:
                        result["failed"].append({"record_id": row["record_id"], "error": str(exc)})
                    continue

                result["inserted"].extend(
                    {"record_id": r["record_id"], "dek_id": r["dek_id"]} for r, _ in encrypted
                )
                if progress:
                    progress(len(result["inserted"]), len(todo))
        return result
    finally:
        if own_conn:
            conn.close()


def _batch_put(ddb, items: list[tuple[str, bytes, str]], max_attempts: int = 8) -> None:
    """BatchWriteItem with retry of UnprocessedItems"""
    import time

    request = {config.DEK_TABLE_NAME: [
        {"PutRequest": {"Item": _dek_item(d, w, r)}} for d, w, r in items
    ]}
    for attempt in range(max_attempts):
        response = ddb.batch_write_item(RequestItems=request)
        request = response.get("UnprocessedItems") or {}
        if not request:
            return
        time.sleep(min(0.05 * (2 ** attempt), 2.0))
    raise RuntimeError("DynamoDB left items unprocessed after retries.")



### CLI: load synthetic dataset
def load_dataset_file(path: str) -> list[dict]:
    p = Path(path)
    if p.suffix.lower() == ".json":
        with p.open(encoding="utf-8") as f:
            return json.load(f)
    with p.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypt and load synthetic records.")
    parser.add_argument("--load", required=True, help="dataset.json or dataset.csv")
    parser.add_argument("--limit", type=int, default=None, help="Only load the first N records.")
    parser.add_argument("--workers", type=int, default=8, help="Parallel KMS calls.")
    args = parser.parse_args()

    records = load_dataset_file(args.load)
    if args.limit is not None:
        records = records[: args.limit]

    def progress(done, total):
        print(f"  ... {done}/{total} encrypted and stored")

    print(f"Encrypting {len(records)} record(s) from {args.load} ...")
    res = encrypt_and_insert_records(records, max_workers=args.workers, progress=progress)
    print(f"Inserted: {len(res['inserted'])}   Skipped (already present): "
          f"{len(res['skipped'])}   Failed: {len(res['failed'])}")
    for f in res["failed"][:10]:
        print(f"  FAILED {f['record_id']}: {f['error']}")


if __name__ == "__main__":
    main()
