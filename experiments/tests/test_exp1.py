"""end-to-end dry run of Experiment 1 without real AWS."""

from __future__ import annotations

import argparse
import csv
import json
import os
import uuid
from pathlib import Path

import boto3
import pytest

moto = pytest.importorskip("moto")
psycopg = pytest.importorskip("psycopg")
from psycopg.conninfo import make_conninfo  # noqa: E402

from crypto_shredding import config, control, dataset, deletion, encryption  # noqa: E402
from experiments import exp1_snapshot as exp1  # noqa: E402

PROJECT_DIR = Path(__file__).resolve().parents[2]
SQL_DIR = Path(os.environ.get("CS_SQL_DIR", PROJECT_DIR / "docs"))
SCHEMAS = [os.environ.get("CS_SCHEMA_SQL", SQL_DIR / "schema_encrypted.sql"),
           os.environ.get("CS_DELETION_LOG_SQL", SQL_DIR / "schema_deletion_log.sql"),
           os.environ.get("CS_CONTROL_SQL", SQL_DIR / "schema_control_plain.sql")]


def _ns(**kw):
    return argparse.Namespace(**kw)


@pytest.fixture()
def env(tmp_path, monkeypatch):
    base = os.environ.get("TEST_DATABASE_URL")
    if not base:
        pytest.skip("TEST_DATABASE_URL not set")
    tag = uuid.uuid4().hex[:8]
    live_db, restore_db = f"exp1_live_{tag}", f"exp1_restore_{tag}"
    with psycopg.connect(base, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {live_db}")
    live_dsn = make_conninfo(base, dbname=live_db)
    with psycopg.connect(live_dsn, autocommit=True) as c:
        for path in SCHEMAS:
            c.execute(Path(path).read_text(encoding="utf-8"))

    old_url = os.environ.get("DATABASE_URL")
    os.environ["DATABASE_URL"] = live_dsn
    encryption._schema_checked = False
    deletion._log_checked = False
    control._checked = False

    # results into a temp folder
    monkeypatch.setattr(exp1, "EXP_DIR", tmp_path / "exp1")
    monkeypatch.setattr(exp1, "PLAN_FILE", tmp_path / "exp1" / "plan.json")
    monkeypatch.setattr(exp1, "DELETIONS_CSV", tmp_path / "exp1" / "deletions.csv")
    monkeypatch.setattr(exp1, "SUMMARY_CSV", tmp_path / "exp1" / "summary.csv")

    os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing",
                      AWS_DEFAULT_REGION=config.REGION)
    with moto.mock_aws():
        config.reset_clients()
        kms = boto3.client("kms", region_name=config.REGION)
        kms.create_alias(AliasName=config.KMS_KEY_ALIAS,
                         TargetKeyId=kms.create_key()["KeyMetadata"]["KeyId"])
        boto3.client("dynamodb", region_name=config.REGION).create_table(
            TableName=config.DEK_TABLE_NAME,
            KeySchema=[{"AttributeName": "dek_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "dek_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST", DeletionProtectionEnabled=True)
        ddb = boto3.client("dynamodb", region_name=config.REGION)
        arn = ddb.describe_table(TableName=config.DEK_TABLE_NAME)["Table"]["TableArn"]
        policy = (PROJECT_DIR / "infra" / "policy_dek_table_resource_policy.json").read_text()
        ddb.put_resource_policy(ResourceArn=arn, Policy=policy.replace(
            "arn:aws:dynamodb:eu-west-1:044986459327:table/personal_records_deks", arn))
        yield {"base": base, "live_db": live_db, "restore_db": restore_db, "dir": tmp_path / "exp1"}
    config.reset_clients()
    if old_url is None:
        os.environ.pop("DATABASE_URL", None)
    else:
        os.environ["DATABASE_URL"] = old_url
    with psycopg.connect(base, autocommit=True) as admin:
        for db in (restore_db, live_db):
            admin.execute(f"DROP DATABASE IF EXISTS {db} WITH (FORCE)")


def _snapshot(env):
    """Simulated snapshot: byte-for-byte copy of the live test database."""
    with psycopg.connect(env["base"], autocommit=True) as admin:
        admin.execute(f"DROP DATABASE IF EXISTS {env['restore_db']} WITH (FORCE)")
        admin.execute(f"CREATE DATABASE {env['restore_db']} TEMPLATE {env['live_db']}")


def _resolved_live_host() -> str:
    """The host psycopg actually connects to for DATABASE_URL (from .pgpass /
    PGHOST, not necessarily written in the DSN string itself)."""
    with psycopg.connect(os.environ["DATABASE_URL"]) as c:
        return c.info.host


def _prepare(n_load=240, sample=80, positive=80):
    dataset.load(dataset.generate_records(n_load, seed=7), verify=0)
    exp1.cmd_prepare(_ns(sample=sample, positive=positive, seed=1, precheck="all", workers=4,
                         force=False, ignore_keystore=False))


def _delete():
    exp1.cmd_delete(_ns(snapshot=["sim-before"], no_audit=True, resume=False, yes=True, workers=4))


def _check(env, label, monkeypatch):
    """Point `check` at a second database on the SAME server, standing in for a
    restored snapshot. The live-vs-restore host guard is exercised on its own in
    test_exp1_refuses_live_database, so here it is bypassed (not disabled) by
    making the live host it compares against a value that can never match a real
    endpoint -- the restore connection itself still goes to the real resolved
    host, over the real network path, exactly as on the app server."""
    monkeypatch.setattr(exp1, "_live_host", lambda conn: "unit-test-sentinel-host.invalid")
    exp1.cmd_check(_ns(host=_resolved_live_host(), snapshot="sim-before", label=label,
                       dbname=env["restore_db"], workers=4))
    with open(env["dir"] / "summary.csv", newline="") as f:
        return {r["label"]: r for r in csv.DictReader(f)}[label]


def test_exp1_end_to_end(env, monkeypatch):
    _prepare()
    plan = json.loads((env["dir"] / "plan.json").read_text())
    assert plan["precheck"]["readable_pct"] == 100.0
    assert len(plan["deleted_ids"]) == 80 and not set(plan["deleted_ids"]) & set(plan["positive_ids"])
    ks = plan["environment"]["key_store"]
    assert ks["deletion_protection"] and ks["pitr_off"] and ks["no_on_demand_backups"]
    assert ks["policy_denies_key_copies"] and ks["policy_restricts_delete"]

    _snapshot(env)                      # snapshot BEFORE deletion
    _delete()
    plan = json.loads((env["dir"] / "plan.json").read_text())
    v = plan["deletion"]["live_verification"]
    assert v["encrypted_rows_left"] == 0 and v["control_rows_left"] == 0 and v["deks_left"] == 0
    assert v["positive_deks_present"] == 80

    r = _check(env, "sim", monkeypatch)
    assert r["m1_encrypted_present_pct"] == "100.0" and r["m1_control_present_pct"] == "100.0"
    assert r["m2_decryptable"] == "0" and r["m2_attempted"] == "80"
    assert r["m3_control_readable_pct"] == "100.0"
    assert r["m4_positive_decrypt_match_pct"] == "100.0"
    assert r["m5_plaintext_hits"] == "0" and r["m5_scan_sensitivity_pct"] == "100.0"
    assert r["m6_key_missing"] == "80"
    assert r["valid"] == "True" and r["hypothesis_supported"] == "True"

    # no personal data in any result file
    rec = (env["dir"] / "restores" / "sim" / "records.csv").read_text()
    assert "@" not in rec and "@" not in (env["dir"] / "plan.json").read_text()

    exp1.cmd_report(_ns())
    assert (env["dir"] / "exp1_results.md").exists()
    assert (env["dir"] / "exp1_chart.png").stat().st_size > 10_000


def test_exp1_flags_snapshot_taken_after_deletion(env, monkeypatch):
    _prepare(n_load=120, sample=40, positive=40)
    _delete()
    _snapshot(env)                      # WRONG order: snapshot after deletion
    r = _check(env, "late", monkeypatch)
    assert r["valid"] == "False" and r["hypothesis_supported"] == "False"
    assert "deletion" in r["notes"] or "does not contain" in r["notes"]


def test_exp1_refuses_live_database(env):
    _prepare(n_load=120, sample=40, positive=40)
    _snapshot(env)
    _delete()
    live_host = _resolved_live_host()
    with pytest.raises(SystemExit):
        exp1.cmd_check(_ns(host=live_host, snapshot="sim-before", label="x", dbname=None, workers=2))


def test_exp1_stops_if_key_table_unprotected(env):
    ddb = boto3.client("dynamodb", region_name=config.REGION)
    ddb.update_table(TableName=config.DEK_TABLE_NAME, DeletionProtectionEnabled=False)
    with pytest.raises(SystemExit, match="deletion protection is OFF"):
        _prepare(n_load=20, sample=5, positive=5)
    ddb.update_table(TableName=config.DEK_TABLE_NAME, DeletionProtectionEnabled=True)
    ddb.create_backup(TableName=config.DEK_TABLE_NAME, BackupName="oops")
    with pytest.raises(SystemExit, match="on-demand backup"):
        exp1.cmd_prepare(_ns(sample=5, positive=5, seed=1, precheck="all", workers=2,
                             force=False, ignore_keystore=False))
