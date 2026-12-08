"""
per-function tests for the crypto-shredding pipeline
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

import boto3
import pytest

moto = pytest.importorskip("moto")
psycopg = pytest.importorskip("psycopg")

from crypto_shredding import audit, config, control, dataset, decryption, deletion, encryption  # noqa: E402
from crypto_shredding.exceptions import (  # noqa: E402
    DecryptionIntegrityError,
    RecordAlreadyExistsError,
    RecordNotFoundError,
    RecordShreddedError,
)

PROJECT_DIR = Path(__file__).resolve().parents[2]
SCHEMA_SQL = Path(os.environ.get(
    "CS_SCHEMA_SQL", PROJECT_DIR / "docs" / "schema_encrypted.sql"))
DELETION_LOG_SQL = Path(os.environ.get(
    "CS_DELETION_LOG_SQL", PROJECT_DIR / "docs" / "schema_deletion_log.sql"))
CONTROL_SQL = Path(os.environ.get(
    "CS_CONTROL_SQL", PROJECT_DIR / "docs" / "schema_control_plain.sql"))
DATASET = Path(os.environ.get(
    "CS_TEST_DATASET", PROJECT_DIR / "docs" / "DatasetPreparation" / "dataset.json"))


### Fixtures
@pytest.fixture(scope="session")
def pg_schema():
    base = os.environ.get("TEST_DATABASE_URL")
    if not base:
        pytest.skip("TEST_DATABASE_URL not set")
    schema = f"cs_test_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(base, autocommit=True) as admin:
        admin.execute(f"CREATE SCHEMA {schema}")
    dsn = f"{base} options='-csearch_path={schema},public'"
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(SCHEMA_SQL.read_text(encoding="utf-8"))
        conn.execute(DELETION_LOG_SQL.read_text(encoding="utf-8"))
        conn.execute(CONTROL_SQL.read_text(encoding="utf-8"))
    old = os.environ.get("DATABASE_URL")
    os.environ["DATABASE_URL"] = dsn
    encryption._schema_checked = False
    deletion._log_checked = False
    control._checked = False
    yield dsn
    if old is None:
        os.environ.pop("DATABASE_URL", None)
    else:
        os.environ["DATABASE_URL"] = old
    with psycopg.connect(base, autocommit=True) as admin:
        admin.execute(f"DROP SCHEMA {schema} CASCADE")


@pytest.fixture()
def aws():
    """Fresh mocked KMS key + DynamoDB table for each test."""
    saved = {k: os.environ.pop(k, None) for k in ("AWS_ENDPOINT_URL",)}
    os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing",
                      AWS_DEFAULT_REGION=config.REGION)
    with moto.mock_aws():
        config.reset_clients()
        kms = boto3.client("kms", region_name=config.REGION)
        key_id = kms.create_key()["KeyMetadata"]["KeyId"]
        kms.create_alias(AliasName=config.KMS_KEY_ALIAS, TargetKeyId=key_id)
        boto3.client("dynamodb", region_name=config.REGION).create_table(
            TableName=config.DEK_TABLE_NAME,
            KeySchema=[{"AttributeName": "dek_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "dek_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield
    config.reset_clients()
    for k, v in saved.items():
        if v is not None:
            os.environ[k] = v


@pytest.fixture()
def records():
    """A few synthetic records with fresh record_ids."""
    if DATASET.exists():
        data = json.loads(DATASET.read_text(encoding="utf-8"))[:5]
    else:
        from faker import Faker
        fake = Faker()
        data = [{"full_name": fake.name(), "email": fake.email(),
                 "date_of_birth": "1990-01-01", "address": fake.address()} for _ in range(5)]
    return [dict(r, record_id=str(uuid.uuid4()), dek_id=None) for r in data]


@pytest.fixture()
def ganache():
    try:
        audit._w3 = None
        audit.get_web3()
    except Exception:
        pytest.skip(f"Ganache not reachable at {config.GANACHE_URL}")


@pytest.fixture()
def state_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STATE_DIR", tmp_path)
    monkeypatch.setattr(config, "AUDIT_DEPLOYMENT_FILE", tmp_path / "audit_contract.json")
    monkeypatch.setattr(config, "AUDIT_PENDING_FILE", tmp_path / "audit_pending.jsonl")
    return tmp_path


PII = encryption.PII_FIELDS


### Pure crypto helpers (no infrastructure)
def test_field_nonces_are_distinct():
    base = os.urandom(encryption.NONCE_SIZE)
    nonces = {encryption.derive_field_nonce(base, i) for i in range(len(PII))}
    assert len(nonces) == len(PII)
    assert encryption.derive_field_nonce(base, 0) == base


def test_event_hash_is_documented_sha256():
    import hashlib
    rid, did = str(uuid.uuid4()), str(uuid.uuid4())
    ts = "2026-09-25T10:00:00.000000+00:00"
    expected = "0x" + hashlib.sha256(f"{rid}|{did}|{ts}".encode()).hexdigest()
    assert audit.compute_event_hash(rid, did, ts) == expected
    # equivalent spellings normalise to the same hash
    assert audit.compute_event_hash(rid.upper(), did, "2026-09-25T10:00:00Z") == expected


### 1. encryption
def test_encrypt_and_insert_record(pg_schema, aws, records):
    out = encryption.encrypt_and_insert_record(records[0])
    assert set(out) == {"record_id", "dek_id"}
    row = decryption.fetch_encrypted_row(out["record_id"])
    for f in PII:
        assert records[0][f].encode() not in row[f]  # stored as ciphertext
    assert decryption.fetch_dek_item(out["dek_id"])["record_id"] == out["record_id"]
    with pytest.raises(RecordAlreadyExistsError):
        encryption.encrypt_and_insert_record(records[0])


def test_batch_insert_skips_existing(pg_schema, aws, records):
    encryption.encrypt_and_insert_record(records[0])
    res = encryption.encrypt_and_insert_records(records)
    assert len(res["inserted"]) == len(records) - 1
    assert res["skipped"] == [records[0]["record_id"]]
    assert res["failed"] == []
    assert len({r["dek_id"] for r in res["inserted"]}) == len(res["inserted"])  # one DEK per record


def test_plaintext_dek_never_escapes(pg_schema, aws, records, capsys, monkeypatch):
    """Capture every plaintext DEK KMS and confirm"""
    seen, buffers = [], []
    real_client = config.kms_client()
    real_wipe = encryption.wipe

    class Spy:
        def __getattr__(self, name):
            return getattr(real_client, name)

        def generate_data_key(self, **kw):
            resp = real_client.generate_data_key(**kw)
            seen.append(bytes(resp["Plaintext"]))
            return resp

    def spy_wipe(buf):
        real_wipe(buf)
        if buf is not None:
            buffers.append(buf)

    monkeypatch.setattr(config, "kms_client", lambda: Spy())
    monkeypatch.setattr(encryption, "wipe", spy_wipe)
    out = encryption.encrypt_and_insert_record(records[1])
    printed = capsys.readouterr()
    blob = json.dumps(out).encode() + printed.out.encode() + printed.err.encode()
    assert seen
    for dek in seen:
        assert dek not in blob and dek.hex().encode() not in blob
    assert buffers and all(b == bytearray(len(b)) for b in buffers)  # zeroed


### 2. decryption
def test_decrypt_roundtrip(pg_schema, aws, records):
    out = encryption.encrypt_and_insert_record(records[2])
    rec = decryption.decrypt_record(out["record_id"])
    for f in PII:
        assert rec[f] == records[2][f].strip()


def test_decrypt_not_found(pg_schema, aws):
    with pytest.raises(RecordNotFoundError):
        decryption.decrypt_record(str(uuid.uuid4()))


def test_tampered_ciphertext_is_integrity_error_not_shredded(pg_schema, aws, records):
    out = encryption.encrypt_and_insert_record(records[3])
    row = decryption.fetch_encrypted_row(out["record_id"])
    bad = bytearray(row["email"])
    bad[0] ^= 1
    with pytest.raises(DecryptionIntegrityError):
        decryption.decrypt_encrypted_row(dict(row, email=bytes(bad)))


### 3. deletion (+ the key acceptance check from the brief)
def _live_row_count(record_id):
    conn = config.pg_connect()
    try:
        return conn.execute("SELECT count(*) FROM personal_records WHERE record_id = %s",
                            (record_id,)).fetchone()[0]
    finally:
        conn.close()


def test_crypto_shred_then_decrypt_reports_shredded(pg_schema, aws, records, state_dir):
    out = encryption.encrypt_and_insert_record(records[4])
    before = decryption.fetch_encrypted_row(out["record_id"])  # stands in for a snapshot/WAL copy

    res = deletion.crypto_shred(out["record_id"], write_audit=False)
    assert res["status"] == "shredded" and res["dek_destroyed"] and res["row_deleted"]
    assert res["dek_id"] == out["dek_id"]

    # live row gone, deletion logged (no PII), DEK gone
    assert _live_row_count(out["record_id"]) == 0
    log = deletion.get_deletion_log(out["record_id"])
    assert log["dek_id"] == out["dek_id"] and log["deleted_at"] == res["deleted_at"]
    assert log["audit_status"] == "pending"
    assert decryption.fetch_dek_item(out["dek_id"]) is None

    # the application reports "shredded", precisely
    with pytest.raises(RecordShreddedError) as exc:
        decryption.decrypt_record(out["record_id"])
    assert exc.value.as_dict() == {"status": "shredded", "record_id": out["record_id"],
                                   "dek_id": out["dek_id"]}
    assert decryption.try_decrypt_record(out["record_id"])["status"] == "shredded"

    # a surviving copy of the ciphertext (as restored from a snapshot / WAL) is unreadable
    with pytest.raises(RecordShreddedError):
        decryption.decrypt_encrypted_row(before)

    # idempotent; shredded ids are never reused
    assert deletion.crypto_shred(out["record_id"], write_audit=False)["status"] == "already_shredded"
    with pytest.raises(RecordAlreadyExistsError):
        encryption.encrypt_and_insert_record(records[4] | {"record_id": out["record_id"]})


def test_shred_affects_only_target_record(pg_schema, aws, records, state_dir):
    ids = [encryption.encrypt_and_insert_record(r)["record_id"] for r in records[:3]]
    deletion.crypto_shred(ids[0], write_audit=False)
    assert [decryption.try_decrypt_record(i)["status"] for i in ids] == \
        ["shredded", "decrypted", "decrypted"]


def test_row_is_kept_if_key_deletion_fails(pg_schema, aws, records, state_dir, monkeypatch):
    """The live row may only be removed AFTER the key is destroyed."""
    out = encryption.encrypt_and_insert_record(records[0])

    def boom(*a, **k):
        raise RuntimeError("DynamoDB unavailable")

    monkeypatch.setattr(deletion, "_delete_dek_item", boom)
    with pytest.raises(RuntimeError):
        deletion.crypto_shred(out["record_id"], write_audit=False)
    assert _live_row_count(out["record_id"]) == 1
    assert deletion.get_deletion_log(out["record_id"]) is None
    assert decryption.try_decrypt_record(out["record_id"])["status"] == "decrypted"


def test_interrupted_deletion_is_completed_on_retry(pg_schema, aws, records, state_dir, monkeypatch):
    """Key destroyed, then PostgreSQL fails: data is already unreadable, and a
    second call finishes the job."""
    out = encryption.encrypt_and_insert_record(records[1])
    real = deletion._log_and_delete_row

    def fail_once(*a, **k):
        raise RuntimeError("connection lost")

    monkeypatch.setattr(deletion, "_log_and_delete_row", fail_once)
    with pytest.raises(RuntimeError):
        deletion.crypto_shred(out["record_id"], write_audit=False)
    assert decryption.fetch_dek_item(out["dek_id"]) is None        # key already gone
    assert _live_row_count(out["record_id"]) == 1                    # row not yet removed
    assert decryption.try_decrypt_record(out["record_id"])["status"] == "shredded"

    monkeypatch.setattr(deletion, "_log_and_delete_row", real)
    res = deletion.crypto_shred(out["record_id"], write_audit=False)
    assert res["status"] == "completed" and res["row_deleted"]
    assert _live_row_count(out["record_id"]) == 0
    assert deletion.get_deletion_log(out["record_id"]) is not None


def test_audit_failure_is_recorded_as_pending(pg_schema, aws, records, state_dir, monkeypatch):
    out = encryption.encrypt_and_insert_record(records[2])
    monkeypatch.setattr(config, "GANACHE_URL", "http://127.0.0.1:1")
    audit._w3 = None
    res = deletion.crypto_shred(out["record_id"])
    assert res["status"] == "shredded" and res["audit_error"] and res["row_deleted"]
    assert deletion.get_deletion_log(out["record_id"])["audit_status"] == "pending"
    audit._w3 = None


### 4. audit (needs Ganache)
def test_audit_write_verify_and_tamper(ganache, state_dir):
    rid, did = str(uuid.uuid4()), str(uuid.uuid4())
    ts = "2026-09-25T12:00:00.123456+00:00"
    w = audit.write_deletion_hash(rid, did, ts)
    v = audit.verify_deletion_hash(rid, did, ts, w["tx_hash"])
    assert v["match"] and v["onchain_hash"] == v["recomputed_hash"] == w["event_hash"]
    assert not audit.verify_deletion_hash(rid, str(uuid.uuid4()), ts, w["tx_hash"])["match"]
    assert audit.find_deletion_entry(rid)["tx_hash"] == w["tx_hash"]

    report = audit.tamper_test(rid, did, ts, w["tx_hash"])
    assert report["tamper_rejected"], report


def test_full_pipeline_with_audit(pg_schema, aws, records, ganache, state_dir):
    out = encryption.encrypt_and_insert_record(records[1])
    res = deletion.crypto_shred(out["record_id"])
    assert res["audit"] and res["audit_error"] is None

    # The auditor needs only deletion_log + the chain (the live row is gone)
    log = deletion.get_deletion_log(out["record_id"])
    assert log["audit_status"] == "recorded" and log["audit_tx_hash"] == res["audit"]["tx_hash"]
    v = audit.verify_deletion_hash(log["record_id"], log["dek_id"], log["deleted_at"], log["audit_tx_hash"])
    assert v["match"]
    assert any(e["record_id"] == out["record_id"] for e in deletion.list_deletion_events())


def test_pending_audits_are_retried(pg_schema, aws, records, ganache, state_dir, monkeypatch):
    out = encryption.encrypt_and_insert_record(records[3])
    real_url = config.GANACHE_URL
    monkeypatch.setattr(config, "GANACHE_URL", "http://127.0.0.1:1")
    audit._w3 = None
    deletion.crypto_shred(out["record_id"])
    monkeypatch.setattr(config, "GANACHE_URL", real_url)
    audit._w3 = None
    assert deletion.retry_pending_audits()["still_pending"] == 0
    log = deletion.get_deletion_log(out["record_id"])
    assert log["audit_status"] == "recorded"
    assert audit.verify_deletion_hash(log["record_id"], log["dek_id"], log["deleted_at"],
                                      log["audit_tx_hash"])["match"]


### 5. control group + dataset loader
def test_generated_dataset_is_reproducible():
    a = dataset.generate_records(50, seed=123)
    b = dataset.generate_records(50, seed=123)
    assert [r["record_id"] for r in a] == [r["record_id"] for r in b]
    assert [r["email"] for r in a] == [r["email"] for r in b]
    assert len({r["email"] for r in a}) == 50
    assert dataset.generate_records(5, seed=124)[0]["record_id"] != a[0]["record_id"]


def test_load_both_paths_same_ids_and_values(pg_schema, aws):
    recs = dataset.generate_records(40, seed=7)
    before = dataset.counts()
    report = dataset.load(recs, target="both", workers=4, verify=40)
    assert report["plain"]["inserted"] == 40 and report["encrypted"]["inserted"] == 40
    assert report["verify"]["encrypted_ok"] == 40 and report["verify"]["plain_ok"] == 40
    after = report["counts"]
    assert after["personal_records"] - before["personal_records"] == 40
    assert after["personal_records_plain"] - before["personal_records_plain"] == 40
    # re-loading the same seed skips everything (resumable, no duplicates)
    again = dataset.load(recs, target="both", workers=4, verify=0)
    assert again["plain"]["inserted"] == 0 and again["encrypted"]["inserted"] == 0


def test_control_sql_delete_vs_crypto_shred(pg_schema, aws, state_dir):
    recs = dataset.generate_records(2, seed=99)
    dataset.load(recs, target="both", workers=2, verify=0)
    rid = recs[0]["record_id"]

    # control: plaintext row readable, then SQL DELETE removes it and logs it
    assert control.get_record(rid)["full_name"] == recs[0]["full_name"]
    res = control.sql_delete(rid)
    assert res["status"] == "deleted"
    with pytest.raises(RecordNotFoundError):
        control.get_record(rid)
    assert rid in control.list_deleted()
    assert control.sql_delete(rid)["status"] == "not_found"

    # the same record_id on the crypto-shredding path is independent
    assert decryption.try_decrypt_record(rid)["status"] == "decrypted"
    deletion.crypto_shred(rid, write_audit=False)
    assert decryption.try_decrypt_record(rid)["status"] == "shredded"
    assert decryption.try_decrypt_record(recs[1]["record_id"])["status"] == "decrypted"
