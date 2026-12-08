""" Decryption - to decrypt an existing record"""

from __future__ import annotations

import uuid

from botocore.exceptions import ClientError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config
from .encryption import (
    PII_FIELDS,
    derive_field_nonce,
    field_aad,
    kms_encryption_context,
    wipe,
)
from .exceptions import (
    DecryptionIntegrityError,
    DekOwnershipMismatchError,
    RecordNotFoundError,
    RecordShreddedError,
)

_SELECT_SQL = (
    "SELECT record_id::text, full_name, email, date_of_birth, address, "
    "encryption_nonce, dek_id::text, consent_status, created_at "
    "FROM personal_records WHERE record_id = %s"
)
_COLUMNS = ("record_id", *PII_FIELDS, "encryption_nonce", "dek_id", "consent_status", "created_at")


def _canonical_uuid(value: str) -> str:
    try:
        return str(uuid.UUID(str(value).strip()))
    except ValueError:
        raise ValueError(f"'{value}' is not a valid UUID.") from None


def fetch_encrypted_row(record_id: str, *, conn=None) -> dict:
    """Return the raw PostgreSQL row as a dict."""
    record_id = _canonical_uuid(record_id)
    own_conn = conn is None
    conn = conn or config.pg_connect(read_only=True)
    try:
        with conn.cursor() as cur:
            cur.execute(_SELECT_SQL, (record_id,))
            row = cur.fetchone()
    finally:
        if own_conn:
            conn.close()
    if row is None:
        raise RecordNotFoundError(record_id)
    out = dict(zip(_COLUMNS, row))
    for name in (*PII_FIELDS, "encryption_nonce"):
        out[name] = bytes(out[name])
    return out


def fetch_dek_item(dek_id: str) -> dict | None:
    """Read data from DynamoDB"""
    response = config.dynamodb_client().get_item(
        TableName=config.DEK_TABLE_NAME,
        Key={"dek_id": {"S": dek_id}},
        ConsistentRead=True,
    )
    item = response.get("Item")
    if item is None:
        return None
    return {
        "dek_id": item["dek_id"]["S"],
        "wrapped_dek": bytes(item["wrapped_dek"]["B"]),
        "record_id": item.get("record_id", {}).get("S"),
        "created_at": item.get("created_at", {}).get("S"),
    }


def dek_exists(dek_id: str) -> bool:
    return fetch_dek_item(dek_id) is not None


def _unwrap_dek(wrapped_dek: bytes, record_id: str, dek_id: str) -> bytearray:
    """KMS Decrypt -> plaintext DEK"""
    try:
        response = config.kms_client().decrypt(
            CiphertextBlob=wrapped_dek,
            KeyId=config.KMS_KEY_ALIAS,
            EncryptionContext=kms_encryption_context(record_id, dek_id),
        )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("InvalidCiphertextException", "IncorrectKeyException"):
            raise DecryptionIntegrityError(
                f"KMS refused to unwrap DEK {dek_id} for record {record_id} ({code})."
            ) from None
        raise
    plaintext_dek = bytearray(response.pop("Plaintext"))
    del response
    return plaintext_dek


def decrypt_encrypted_row(row: dict) -> dict:
    """Decrypt data from PostgreSQL"""
    record_id = _canonical_uuid(row["record_id"])
    dek_id = _canonical_uuid(row["dek_id"])

    item = fetch_dek_item(dek_id)
    if item is None:
        raise RecordShreddedError(record_id, dek_id)
    if item["record_id"] and item["record_id"] != record_id:
        raise DekOwnershipMismatchError(
            f"DEK {dek_id} belongs to record {item['record_id']}, not {record_id}."
        )

    plaintext_dek = None
    try:
        plaintext_dek = _unwrap_dek(item["wrapped_dek"], record_id, dek_id)
        aead = AESGCM(plaintext_dek)
        base_nonce = bytes(row["encryption_nonce"])
        decrypted = {}
        for i, name in enumerate(PII_FIELDS):
            try:
                decrypted[name] = aead.decrypt(
                    derive_field_nonce(base_nonce, i), bytes(row[name]), field_aad(record_id, name)
                ).decode("utf-8")
            except InvalidTag:
                raise DecryptionIntegrityError(
                    f"AES-GCM authentication failed for {name} of record {record_id} "
                    f"(ciphertext, nonce or row binding altered)."
                ) from None
        del aead
    finally:
        wipe(plaintext_dek)
        del plaintext_dek

    return {
        "record_id": record_id,
        **decrypted,
        "dek_id": dek_id,
        "consent_status": row.get("consent_status"),
        "created_at": row["created_at"].isoformat() if hasattr(row.get("created_at"), "isoformat") else row.get("created_at"),
    }


def decrypt_record(record_id: str, *, conn=None) -> dict:
    """Return the decrypted record dict"""
    try:
        row = fetch_encrypted_row(record_id, conn=conn)
    except RecordNotFoundError:
        from .deletion import get_deletion_log  # local import avoids a cycle

        log = get_deletion_log(record_id, conn=conn)
        if log is not None:
            raise RecordShreddedError(log["record_id"], log["dek_id"]) from None
        raise
    return decrypt_encrypted_row(row)


def try_decrypt_record(record_id: str, *, conn=None) -> dict:
    """return status message"""
    try:
        record = decrypt_record(record_id, conn=conn)
        return {"status": "decrypted", "record_id": record["record_id"], "record": record}
    except RecordShreddedError as exc:
        return exc.as_dict()
    except RecordNotFoundError as exc:
        return {"status": "not_found", "record_id": exc.record_id}
    except (DecryptionIntegrityError, DekOwnershipMismatchError) as exc:
        return {"status": "integrity_error", "record_id": record_id, "error": str(exc)}


def list_recent_records(limit: int = 10, *, conn=None) -> list[dict]:
    """Listing of recent records"""
    own_conn = conn is None
    conn = conn or config.pg_connect(read_only=True)
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT record_id::text, dek_id::text, created_at FROM personal_records "
                "ORDER BY created_at DESC LIMIT %s",
                (limit,),
            )
            rows = cur.fetchall()
    finally:
        if own_conn:
            conn.close()
    return [{"record_id": r, "dek_id": d, "created_at": c} for r, d, c in rows]
