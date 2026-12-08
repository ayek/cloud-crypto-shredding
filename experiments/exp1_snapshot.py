"""
Experiment 1: Snapshot irrecoverability
"""

from __future__ import annotations

import argparse
import os
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from crypto_shredding import config, control, dataset, decryption, deletion
from crypto_shredding.encryption import PII_FIELDS
from crypto_shredding.exceptions import (
    DecryptionIntegrityError,
    DekOwnershipMismatchError,
    RecordShreddedError,
)

from . import common
from .common import pct, say

EXP_DIR = common.RESULTS_DIR / "exp1"
PLAN_FILE = EXP_DIR / "plan.json"
DELETIONS_CSV = EXP_DIR / "deletions.csv"
SUMMARY_CSV = EXP_DIR / "summary.csv"

HYPOTHESIS = {
    "H1": "0% of crypto-shredded records can be decrypted after the snapshot is restored.",
    "H0": "At least one crypto-shredded record can still be decrypted after restore.",
    "control_expectation": "100% of SQL-deleted plaintext records are readable after restore.",
}

SUMMARY_FIELDS = [
    "label", "snapshot", "snapshot_type", "snapshot_created", "restored_instance", "checked_at",
    "n_deleted", "n_positive",
    "m1_encrypted_present_pct", "m1_control_present_pct", "m1_positive_present_pct",
    "m2_decryptable", "m2_attempted", "m2_decryptable_pct", "m2_ci95_upper_pct",
    "m3_control_readable_pct",
    "m4_positive_decrypt_match_pct",
    "m5_plaintext_hits", "m5_needles", "m5_scan_sensitivity_pct",
    "m6_key_missing", "m6_integrity_error", "m6_other",
    "deletion_log_rows_in_restore", "mean_decrypt_attempt_ms",
    "valid", "hypothesis_supported", "notes",
]

_ENC_SELECT = ("SELECT record_id::text, full_name, email, date_of_birth, address, "
               "encryption_nonce, dek_id::text, consent_status, created_at "
               "FROM personal_records WHERE record_id = ANY(%s::uuid[])")
_ENC_COLUMNS = ("record_id", *PII_FIELDS, "encryption_nonce", "dek_id", "consent_status", "created_at")
_PLAIN_SELECT = ("SELECT record_id::text, full_name, email, date_of_birth::text, address "
                 "FROM personal_records_plain WHERE record_id = ANY(%s::uuid[])")


### Helpers
def _chunks(seq, n=1000):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def fetch_encrypted(conn, ids: list[str]) -> dict[str, dict]:
    out = {}
    with conn.cursor() as cur:
        for chunk in _chunks(ids):
            for row in cur.execute(_ENC_SELECT, (chunk,)).fetchall():
                d = dict(zip(_ENC_COLUMNS, row))
                for f in (*PII_FIELDS, "encryption_nonce"):
                    d[f] = bytes(d[f])
                out[d["record_id"]] = d
    return out


def fetch_plain(conn, ids: list[str]) -> dict[str, dict]:
    out = {}
    with conn.cursor() as cur:
        for chunk in _chunks(ids):
            for rid, *vals in cur.execute(_PLAIN_SELECT, (chunk,)).fetchall():
                out[rid] = dict(zip(PII_FIELDS, vals))
    return out


def attempt_decrypt(row: dict, expected: dict | None = None) -> tuple[str, str, float]:
    """Decrypt an enctypted row"""
    t0 = time.perf_counter()
    try:
        values = decryption.decrypt_encrypted_row(row)
        if expected is None:
            outcome = "decrypted"
        else:
            same = all(str(values[f]) == str(expected[f]) for f in PII_FIELDS)
            outcome = "decrypted_match" if same else "decrypted_mismatch"
        del values
        detail = ""
    except RecordShreddedError:
        outcome, detail = "key_missing", "RecordShreddedError: wrapped DEK not in key store"
    except (DecryptionIntegrityError, DekOwnershipMismatchError) as exc:
        outcome, detail = "integrity_error", type(exc).__name__
    except Exception as exc:  # network, permissions ...
        outcome, detail = "error", f"{type(exc).__name__}: {str(exc)[:120]}"
    return outcome, detail, round((time.perf_counter() - t0) * 1000, 2)


def decrypt_many(rows: list[dict], expected: dict[str, dict] | None, workers: int, label: str):
    results = {}
    total, last = len(rows), [time.perf_counter()]

    def one(row):
        exp = expected.get(row["record_id"]) if expected is not None else None
        return row["record_id"], attempt_decrypt(row, exp)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for i, (rid, res) in enumerate(pool.map(one, rows), 1):
            results[rid] = res
            if time.perf_counter() - last[0] > 10 or i == total:
                last[0] = time.perf_counter()
                say(f"  ... {label}: {i}/{total}")
    return results


def _load_plan() -> dict:
    if not PLAN_FILE.exists():
        sys.exit("No plan yet. Run:  python -m experiments.exp1_snapshot prepare")
    return common.load_json(PLAN_FILE)


def _live_host(conn) -> str:
    return conn.info.host


### 1. prepare
def cmd_prepare(args) -> None:
    if PLAN_FILE.exists() and not args.force:
        plan = common.load_json(PLAN_FILE)
        if plan.get("deletion"):
            sys.exit("This experiment already deleted its sample. Start a new run with "
                     "CS_RESULTS_DIR=<new folder> or move results/exp1 away first.")
        say("A plan already exists; re-run with --force to pick a new sample.")
        return

    # Key-store design rule: replicate and protect, don't back up.
    pitr = common.dynamodb_pitr_status()
    ks = common.key_store_protection()
    problems = []
    if ks["pitr_off"] is False:
        problems.append("point-in-time recovery is ON (DynamoDB -> table -> Backups -> turn it off)")
    if ks["no_on_demand_backups"] is False:
        problems.append(f"{ks['details'].get('on_demand_backups')} on-demand backup(s) exist (delete them)")
    if ks["deletion_protection"] is False:
        problems.append("deletion protection is OFF (DynamoDB -> table -> Actions -> Turn on deletion protection)")
    if problems and not args.ignore_keystore:
        sys.exit("STOP: the key table does not follow the design (no backups, deletion protection on):\n  - "
                 + "\n  - ".join(problems))
    say("Key table: deletion protection "
        + {True: "ON", False: "OFF", None: "not readable"}[ks["deletion_protection"]]
        + ", point-in-time recovery " + {True: "OFF", False: "ON", None: "not readable"}[ks["pitr_off"]]
        + ", on-demand backups " + {True: "none", False: "PRESENT", None: "not readable"}[ks["no_on_demand_backups"]])
    say("Key table resource policy: key copies "
        + {True: "DENIED for everyone", False: "NOT denied", None: "not readable"}[ks.get("policy_denies_key_copies")]
        + ", table delete " + {True: "admin only", False: "NOT restricted", None: "not readable"}[ks.get("policy_restricts_delete")])
    if ks.get("policy_denies_key_copies") is False:
        say("NOTE: attach infra/policy_dek_table_resource_policy.json to the key table (guide step 0a).")

    conn = config.pg_connect(read_only=True)
    try:
        info = common.db_info(conn)
        live_host = _live_host(conn)
        with conn.cursor() as cur:
            eligible = [r[0] for r in cur.execute(
                "SELECT e.record_id::text FROM personal_records e "
                "JOIN personal_records_plain p USING (record_id) ORDER BY 1").fetchall()]
        need = args.sample + args.positive
        if len(eligible) < need:
            sys.exit(f"Only {len(eligible)} records exist in BOTH tables; need {need}. "
                     "Load more with: python -m crypto_shredding.dataset load ...")

        rng = random.Random(args.seed)
        chosen = rng.sample(eligible, need)
        deleted_ids = sorted(chosen[:args.sample])
        positive_ids = sorted(chosen[args.sample:])
        say(f"{len(eligible)} records in both tables. Sample: {len(deleted_ids)} to delete, "
            f"{len(positive_ids)} kept as positive control (seed {args.seed}).")

        to_check = eligible if args.precheck == "all" else deleted_ids + positive_ids
        say(f"Pre-check: decrypting {len(to_check)} records and comparing with the control table ...")
        t0 = time.perf_counter()
        enc = fetch_encrypted(conn, to_check)
        plain = fetch_plain(conn, to_check)
        res = decrypt_many(list(enc.values()), plain, args.workers, "pre-check")
        ok = sum(1 for o, _, _ in res.values() if o == "decrypted_match")
        failures = [{"record_id": rid, "outcome": o, "detail": d}
                    for rid, (o, d, _) in res.items() if o != "decrypted_match"]
        sample_set = set(deleted_ids) | set(positive_ids)
        sample_ok = sum(1 for rid in sample_set if res.get(rid, ("",))[0] == "decrypted_match")
        precheck = {
            "scope": args.precheck, "checked": len(to_check), "readable_and_matching": ok,
            "readable_pct": pct(ok, len(to_check)), "sample_readable": sample_ok,
            "seconds": round(time.perf_counter() - t0, 1),
        }
        if failures:
            common.write_csv(EXP_DIR / "precheck_failures.csv", failures)
        say(f"Pre-check: {ok}/{len(to_check)} readable and identical to the control copy "
            f"({precheck['readable_pct']} %) in {precheck['seconds']} s")
        if sample_ok != len(sample_set):
            sys.exit("STOP: some sampled records are not readable before deletion; see "
                     "results/exp1/precheck_failures.csv")

        with conn.cursor() as cur:
            newest = cur.execute("SELECT max(created_at) FROM personal_records "
                                 "WHERE record_id = ANY(%s::uuid[])", (deleted_ids + positive_ids,)).fetchone()[0]
        counts = dataset.counts(conn=conn)
    finally:
        conn.close()

    rds_live = common.rds_instance_info(live_host)
    plan = {
        "experiment": "Experiment 1: snapshot irrecoverability",
        "hypothesis": HYPOTHESIS,
        "prepared_at": common.iso(common.now_utc()),
        "seed": args.seed,
        "sample_size": len(deleted_ids),
        "positive_control_size": len(positive_ids),
        "eligible_records": len(eligible),
        "newest_sampled_record_created_at": common.iso(newest),
        "precheck": precheck,
        "live_counts_before": counts,
        "environment": {
            **common.run_metadata(),
            "live_db": {**info, "host": live_host, "rds": rds_live},
            "dynamodb_pitr": pitr,
            "key_store": ks,
        },
        "deleted_ids": deleted_ids,
        "positive_ids": positive_ids,
    }
    common.save_json(PLAN_FILE, plan)
    say(f"\nSaved {PLAN_FILE}")
    if None in (ks["deletion_protection"], ks["pitr_off"], ks["no_on_demand_backups"]):
        say("NOTE: some key-table settings could not be read (permission, guide step 0b). Check them "
            "in the console (guide step 0a) and note them in your report.")
    say("\nNEXT (console): RDS -> Databases -> ricdb -> Actions -> Take snapshot -> name "
        "ric-exp1-before.\nWait until its status is 'Available', then run:\n"
        "  python -m experiments.exp1_snapshot delete --snapshot ric-exp1-before")


### 3. delete
def cmd_delete(args) -> None:
    plan = _load_plan()
    if plan.get("deletion", {}).get("finished_at") and not args.resume:
        say("Deletion already finished. Next: restore the snapshot and run `check`.")
        return

    # The snapshot(s) must exist and be newer than the sampled records.
    newest = common.parse_iso(plan["newest_sampled_record_created_at"])
    snaps = []
    for name in args.snapshot:
        info = common.rds_snapshot_info(name)
        if info.get("available"):
            if info["status"] != "available":
                sys.exit(f"Snapshot {name} is '{info['status']}'. Wait until it is 'available'.")
            if common.parse_iso(info["create_time"]) <= newest:
                sys.exit(f"Snapshot {name} was created before the sampled records were loaded; "
                         "it cannot be used for this experiment.")
            say(f"Snapshot {name}: available, created {info['create_time']} (after the data load) - OK")
        else:
            say(f"Could not read snapshot {name} from AWS ({info['reason']}).")
            if not args.yes:
                answer = input(f"Is snapshot '{name}' shown as 'Available' in the RDS console? "
                               "Type YES to continue: ")
                if answer.strip() != "YES":
                    sys.exit("Stopped. Nothing was deleted.")
            info = {"available": False, "snapshot": name, "confirmed_by_operator": True,
                    "confirmed_at": common.iso(common.now_utc())}
        snaps.append(info)

    conn = config.pg_connect()
    ids = plan["deleted_ids"]
    rows, started = [], common.now_utc()
    plan["deletion"] = {"started_at": common.iso(started), "snapshots_before_deletion": snaps,
                        "audit_written": not args.no_audit}
    common.save_json(PLAN_FILE, plan)
    say(f"Deleting {len(ids)} records: crypto-shred (encrypted) + SQL DELETE (control) ...")
    try:
        with conn.cursor() as cur:
            already_plain = {r[0] for r in cur.execute(
                "SELECT record_id::text FROM deletion_log_plain WHERE record_id = ANY(%s::uuid[])",
                (ids,)).fetchall()}
        for i, rid in enumerate(ids, 1):
            row = {"record_id": rid}
            t0 = time.perf_counter()
            try:
                r = deletion.crypto_shred(rid, conn=conn, write_audit=not args.no_audit)
                row.update(dek_id=r["dek_id"], shred_status=r["status"], shred_deleted_at=r["deleted_at"],
                           audit_tx_hash=(r.get("audit") or {}).get("tx_hash", ""),
                           audit_error="yes" if r.get("audit_error") else "")
            except Exception as exc:
                row.update(shred_status="error", shred_error=f"{type(exc).__name__}: {str(exc)[:120]}")
            row["shred_ms"] = round((time.perf_counter() - t0) * 1000, 2)
            t0 = time.perf_counter()
            try:
                s = control.sql_delete(rid, conn=conn)
                status = s["status"]
                if status == "not_found" and rid in already_plain:
                    status = "already_deleted"
                row.update(sql_status=status, sql_deleted_at=s["deleted_at"] if s["status"] == "deleted" else "")
            except Exception as exc:
                row.update(sql_status="error", sql_error=f"{type(exc).__name__}: {str(exc)[:120]}")
            row["sql_ms"] = round((time.perf_counter() - t0) * 1000, 2)
            rows.append(row)
            if i % 100 == 0 or i == len(ids):
                say(f"  ... {i}/{len(ids)}")

        # Verify on the LIVE system
        with conn.cursor() as cur:
            enc_left = cur.execute("SELECT count(*) FROM personal_records WHERE record_id = ANY(%s::uuid[])",
                                   (ids,)).fetchone()[0]
            plain_left = cur.execute("SELECT count(*) FROM personal_records_plain "
                                     "WHERE record_id = ANY(%s::uuid[])", (ids,)).fetchone()[0]
            pos = plan["positive_ids"]
            pos_enc = cur.execute("SELECT count(*) FROM personal_records WHERE record_id = ANY(%s::uuid[])",
                                  (pos,)).fetchone()[0]
            pos_plain = cur.execute("SELECT count(*) FROM personal_records_plain "
                                    "WHERE record_id = ANY(%s::uuid[])", (pos,)).fetchone()[0]
            pos_deks = [r[0] for r in cur.execute(
                "SELECT dek_id::text FROM personal_records WHERE record_id = ANY(%s::uuid[])", (pos,)).fetchall()]
        dek_ids = [r["dek_id"] for r in rows if r.get("dek_id")]
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            keys_left = sum(pool.map(decryption.dek_exists, dek_ids))
            pos_keys = sum(pool.map(decryption.dek_exists, pos_deks))
        counts = dataset.counts(conn=conn)
    finally:
        conn.close()

    fields = ["record_id", "dek_id", "shred_status", "shred_deleted_at", "shred_ms", "audit_tx_hash",
              "audit_error", "shred_error", "sql_status", "sql_deleted_at", "sql_ms", "sql_error"]
    common.write_csv(DELETIONS_CSV, rows, fields)
    ok_shred = sum(1 for r in rows if r.get("shred_status") in ("shredded", "completed", "already_shredded"))
    ok_sql = sum(1 for r in rows if r.get("sql_status") in ("deleted", "already_deleted"))
    verification = {
        "encrypted_rows_left": enc_left, "control_rows_left": plain_left,
        "deks_left": keys_left, "deks_checked": len(dek_ids),
        "positive_encrypted_rows": pos_enc, "positive_control_rows": pos_plain,
        "positive_deks_present": pos_keys,
    }
    plan["deletion"].update({
        "finished_at": common.iso(common.now_utc()),
        "crypto_shredded": ok_shred, "sql_deleted": ok_sql,
        "audit_errors": sum(1 for r in rows if r.get("audit_error")),
        "live_verification": verification, "live_counts_after": counts,
    })
    common.save_json(PLAN_FILE, plan)

    say(f"\nCrypto-shredded: {ok_shred}/{len(ids)}   SQL-deleted: {ok_sql}/{len(ids)}")
    say(f"Live check: encrypted rows left {enc_left}, control rows left {plain_left}, "
        f"keys left {keys_left}/{len(dek_ids)}")
    say(f"Positive control untouched: {pos_enc} encrypted rows, {pos_plain} control rows, "
        f"{pos_keys} keys")
    if plan["deletion"]["audit_errors"]:
        say(f"NOTE: {plan['deletion']['audit_errors']} blockchain audit writes failed (Ganache down?). "
            "They are 'pending' and do not affect Experiment 1. Retry later with "
            "deletion.retry_pending_audits().")
    if enc_left or plain_left or keys_left or ok_shred != len(ids) or ok_sql != len(ids):
        sys.exit("WARNING: deletion incomplete; run the same command again with --resume.")
    say(f"\nSaved {DELETIONS_CSV}\nNEXT (console): restore snapshot {args.snapshot[0]} as "
        "ricdb-exp1-restore (guide step 4), then run:\n"
        f"  python -m experiments.exp1_snapshot check --host <restored-endpoint> --snapshot {args.snapshot[0]}")


### 5. check
def _restored_dsn(host: str, dbname: str | None) -> str:
    from psycopg.conninfo import make_conninfo
    extra = {"host": host}
    if dbname:
        extra["dbname"] = dbname
    return make_conninfo(os.environ.get("DATABASE_URL", ""), **extra)


def _scan(needles: list[bytes], haystack_rows: list[bytes]) -> int:
    """How many needles occur anywhere in the haystack (row-exact)."""
    sep = b"\x00\x01\x00"
    blob = sep.join(haystack_rows)
    hits = 0
    for n in needles:
        if n in blob and any(n in r for r in haystack_rows):  # confirm per row
            hits += 1
    return hits


def cmd_check(args) -> None:
    plan = _load_plan()
    if not plan.get("deletion", {}).get("finished_at"):
        sys.exit("Run `delete` first.")
    deleted_ids, positive_ids = plan["deleted_ids"], plan["positive_ids"]
    label = args.label or args.snapshot

    live = config.pg_connect(read_only=True)
    live_host = _live_host(live)
    live.close()
    if args.host.strip().lower() == (live_host or "").lower():
        sys.exit("That is the LIVE database. Give the endpoint of the RESTORED instance.")

    rconn = config.pg_connect(_restored_dsn(args.host, args.dbname), read_only=True)
    say(f"Connected (read-only) to restored DB {args.host}")
    try:
        info = common.db_info(rconn)
        enc_del = fetch_encrypted(rconn, deleted_ids)
        plain_del = fetch_plain(rconn, deleted_ids)
        enc_pos = fetch_encrypted(rconn, positive_ids)
        plain_pos = fetch_plain(rconn, positive_ids)
        with rconn.cursor() as cur:
            has_log = cur.execute("SELECT to_regclass('deletion_log') IS NOT NULL").fetchone()[0]
            dl_rows = 0
            if has_log:
                dl_rows = cur.execute("SELECT count(*) FROM deletion_log WHERE record_id = ANY(%s::uuid[])",
                                      (deleted_ids,)).fetchone()[0]
            say("Reading the whole restored encrypted and control tables for the plaintext scan ...")
            enc_blobs, plain_blobs = [], []
            for r in cur.execute("SELECT full_name, email, date_of_birth, address, encryption_nonce "
                                 "FROM personal_records").fetchall():
                enc_blobs.extend(bytes(x) for x in r)
            for r in cur.execute("SELECT full_name, email, date_of_birth::text, address "
                                 "FROM personal_records_plain").fetchall():
                plain_blobs.extend(str(x).encode("utf-8") for x in r)
    finally:
        rconn.close()

    n, npos = len(deleted_ids), len(positive_ids)
    say(f"M1: deleted records present in restore: encrypted {len(enc_del)}/{n}, control {len(plain_del)}/{n}")

    say("M2: trying to decrypt the crypto-shredded records ...")
    m2 = decrypt_many(list(enc_del.values()), None, args.workers, "crypto-shredded")
    say("M4: decrypting the NOT-deleted records (positive control) ...")
    m4 = decrypt_many(list(enc_pos.values()), plain_pos, args.workers, "positive control")

    plain_present = set(plain_del)
    m3_readable = sum(1 for v in plain_del.values() if all(str(v[f] or "").strip() for f in PII_FIELDS))

    say("M5: scanning for plaintext of the deleted records ...")
    needles = sorted({str(v[f]).encode("utf-8") for v in plain_del.values() for f in PII_FIELDS})
    m5_hits = _scan(needles, enc_blobs)
    m5_sens = _scan(needles, plain_blobs)
    n_needles = len(needles)
    del needles, enc_blobs, plain_blobs, plain_del, plain_pos   # plaintext leaves memory here

    # ---- per-record results (no personal data) ----
    out = EXP_DIR / "restores" / label
    records = []
    for rid in deleted_ids:
        o, d, ms = m2.get(rid, ("not_in_restore", "", ""))
        records.append({"record_id": rid, "group": "crypto_shredded", "present_in_restore": rid in enc_del,
                        "outcome": o, "detail": d, "ms": ms})
    for rid in deleted_ids:
        records.append({"record_id": rid, "group": "control_sql_deleted",
                        "present_in_restore": rid in plain_present,
                        "outcome": "readable_plaintext" if rid in plain_present else "not_in_restore",
                        "detail": "", "ms": ""})
    for rid in positive_ids:
        o, d, ms = m4.get(rid, ("not_in_restore", "", ""))
        records.append({"record_id": rid, "group": "not_deleted_encrypted", "present_in_restore": rid in enc_pos,
                        "outcome": o, "detail": d, "ms": ms})
    common.write_csv(out / "records.csv", records)

    # ---- summary ----
    outcomes = [o for o, _, _ in m2.values()]
    k_dec = sum(1 for o in outcomes if o.startswith("decrypted"))
    attempted = len(outcomes)
    ci_upper = common.clopper_pearson(k_dec, attempted)[1] * 100 if attempted else None
    m4_ok = sum(1 for o, _, _ in m4.values() if o == "decrypted_match")
    times = [ms for _, _, ms in list(m2.values()) + list(m4.values()) if isinstance(ms, (int, float))]

    notes = []
    if len(enc_del) < n or len(plain_present) < n:
        notes.append("restored copy does not contain every sampled record (snapshot taken before the "
                     "load or after the deletion?)")
    if dl_rows:
        notes.append(f"{dl_rows} deletion_log rows for the sample exist in the restore: the snapshot was "
                     "taken AFTER (part of) the deletion")
    if m4_ok < npos:
        notes.append("positive control below 100 %: restore or key store problem, so a 0 % result "
                     "would not be meaningful")
    if m5_sens < n_needles:
        notes.append("plaintext scan did not find every value in the control table")
    valid = not notes
    supported = valid and attempted == n and k_dec == 0 and m5_hits == 0

    snap = common.rds_snapshot_info(args.snapshot)
    inst = common.rds_instance_info(args.host)
    summary = {
        "label": label, "snapshot": args.snapshot,
        "snapshot_type": snap.get("type", ""), "snapshot_created": snap.get("create_time", ""),
        "restored_instance": inst.get("instance", args.host), "checked_at": common.iso(common.now_utc()),
        "n_deleted": n, "n_positive": npos,
        "m1_encrypted_present_pct": pct(len(enc_del), n), "m1_control_present_pct": pct(len(plain_present), n),
        "m1_positive_present_pct": pct(len(enc_pos), npos),
        "m2_decryptable": k_dec, "m2_attempted": attempted, "m2_decryptable_pct": pct(k_dec, attempted),
        "m2_ci95_upper_pct": round(ci_upper, 3) if ci_upper is not None else None,
        "m3_control_readable_pct": pct(m3_readable, n),
        "m4_positive_decrypt_match_pct": pct(m4_ok, npos),
        "m5_plaintext_hits": m5_hits, "m5_needles": n_needles,
        "m5_scan_sensitivity_pct": pct(m5_sens, n_needles),
        "m6_key_missing": outcomes.count("key_missing"),
        "m6_integrity_error": outcomes.count("integrity_error"),
        "m6_other": sum(1 for o in outcomes if o in ("error",)),
        "deletion_log_rows_in_restore": dl_rows,
        "mean_decrypt_attempt_ms": round(sum(times) / len(times), 2) if times else None,
        "valid": valid, "hypothesis_supported": supported, "notes": "; ".join(notes),
    }
    common.save_json(out / "summary.json", {**summary, "restored_db": {**info, "host": args.host, "rds": inst},
                                             "snapshot_details": snap,
                                             "m4_outcomes": _count([o for o, _, _ in m4.values()]),
                                             "m2_outcomes": _count(outcomes)})
    common.append_csv(SUMMARY_CSV, summary, SUMMARY_FIELDS)

    say("")
    say(f"Results for restore '{label}'")
    say(f"  M1 deleted rows present in restore   encrypted {summary['m1_encrypted_present_pct']} %   "
        f"control {summary['m1_control_present_pct']} %")
    say(f"  M2 crypto-shredded rows decryptable  {k_dec}/{attempted} = {summary['m2_decryptable_pct']} %"
        f"   (95 % upper bound {summary['m2_ci95_upper_pct']} %)")
    say(f"  M3 SQL-deleted control rows readable {summary['m3_control_readable_pct']} %")
    say(f"  M4 not-deleted rows decrypt + match  {summary['m4_positive_decrypt_match_pct']} %")
    say(f"  M5 plaintext found in encrypted table {m5_hits}/{n_needles} values   "
        f"(scan finds {summary['m5_scan_sensitivity_pct']} % in the control table)")
    say(f"  M6 failure reasons                   key missing {summary['m6_key_missing']}, "
        f"integrity {summary['m6_integrity_error']}, other {summary['m6_other']}")
    say(f"  Valid run: {valid}   H1 supported: {supported}")
    for note in notes:
        say(f"  NOTE: {note}")
    say(f"\nSaved {out}/records.csv, {out}/summary.json and {SUMMARY_CSV}")
    say("NEXT (console): delete the restored instance (guide step 6), then run `report`.")


def _count(items) -> dict:
    out = {}
    for i in items:
        out[i] = out.get(i, 0) + 1
    return out


### 7. report
def cmd_report(args) -> None:
    import csv

    plan = _load_plan()
    if not SUMMARY_CSV.exists():
        sys.exit("No results yet. Run `check` first.")
    with open(SUMMARY_CSV, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    d = plan.get("deletion", {})
    ks = plan["environment"].get("key_store", {})
    lines = [
        "# Experiment 1: Snapshot irrecoverability - results",
        "",
        f"- **H1:** {HYPOTHESIS['H1']}",
        f"- **H0:** {HYPOTHESIS['H0']}",
        f"- **Control expectation:** {HYPOTHESIS['control_expectation']}",
        "",
        "## Set-up",
        "",
        "| Item | Value |",
        "|---|---|",
        f"| Records in both tables | {plan['eligible_records']} |",
        f"| Deleted sample (random, seed {plan['seed']}) | {plan['sample_size']} |",
        f"| Positive control (not deleted) | {plan['positive_control_size']} |",
        f"| Pre-check: readable and identical to control copy | {plan['precheck']['readable_and_matching']}"
        f"/{plan['precheck']['checked']} ({plan['precheck']['readable_pct']} %) |",
        f"| PostgreSQL version | {plan['environment']['live_db']['server_version']} |",
        f"| DB instance class | {plan['environment']['live_db']['rds'].get('class', 'see console')} |",
        f"| Key table: deletion protection | {_yn(ks.get('deletion_protection'), 'ON', 'OFF')} |",
        f"| Key table: point-in-time recovery | {_yn(ks.get('pitr_off'), 'OFF', 'ON')} |",
        f"| Key table: on-demand backups | {_yn(ks.get('no_on_demand_backups'), 'none', 'present')} |",
        f"| Key table policy: backups/restores/exports denied for everyone | {_yn(ks.get('policy_denies_key_copies'), 'yes', 'no')} |",
        f"| Key table policy: delete/reconfigure admin only | {_yn(ks.get('policy_restricts_delete'), 'yes', 'no')} |",
        f"| AWS region | {plan['environment']['aws_region']} |",
        f"| Code fingerprint | {plan['environment']['code_fingerprint']} |",
        "",
        "## Timeline (UTC)",
        "",
        "| Event | Time |",
        "|---|---|",
        f"| Newest sampled record loaded | {plan['newest_sampled_record_created_at']} |",
        f"| Sample chosen + pre-check | {plan['prepared_at']} |",
    ]
    for s in d.get("snapshots_before_deletion", []):
        lines.append(f"| Snapshot `{s.get('snapshot')}` created | "
                     f"{s.get('create_time') or 'confirmed Available by operator at ' + str(s.get('confirmed_at'))} |")
    lines += [
        f"| Deletion started | {d.get('started_at')} |",
        f"| Deletion finished | {d.get('finished_at')} |",
    ]
    for r in rows:
        lines.append(f"| Restore `{r['label']}` checked | {r['checked_at']} |")
    v = d.get("live_verification", {})
    lines += [
        "",
        f"Live system after deletion: {d.get('crypto_shredded')} records crypto-shredded and "
        f"{d.get('sql_deleted')} SQL-deleted; rows left: encrypted {v.get('encrypted_rows_left')}, "
        f"control {v.get('control_rows_left')}; keys left {v.get('deks_left')}.",
        "",
        "## Results per restored snapshot",
        "",
        "| Measure | Expected | " + " | ".join(f"`{r['label']}`" for r in rows) + " |",
        "|---|---|" + "---|" * len(rows),
    ]
    spec = [
        ("M1 Deleted rows present in restore (encrypted)", "100 %", lambda r: f"{r['m1_encrypted_present_pct']} %"),
        ("M1 Deleted rows present in restore (control)", "100 %", lambda r: f"{r['m1_control_present_pct']} %"),
        ("M2 Crypto-shredded rows decryptable", "0 %",
         lambda r: f"{r['m2_decryptable']}/{r['m2_attempted']} = {r['m2_decryptable_pct']} % "
                   f"(95 % CI upper {r['m2_ci95_upper_pct']} %)"),
        ("M3 SQL-deleted control rows readable", "100 %", lambda r: f"{r['m3_control_readable_pct']} %"),
        ("M4 Not-deleted rows decrypt and match", "100 %", lambda r: f"{r['m4_positive_decrypt_match_pct']} %"),
        ("M5 Plaintext values found in encrypted table", "0",
         lambda r: f"{r['m5_plaintext_hits']}/{r['m5_needles']}"),
        ("M5 Scan sensitivity (same scan on control table)", "100 %", lambda r: f"{r['m5_scan_sensitivity_pct']} %"),
        ("M6 Failure reason: key missing", "all", lambda r: r["m6_key_missing"]),
        ("M6 Failure reason: integrity / other", "0", lambda r: f"{r['m6_integrity_error']} / {r['m6_other']}"),
        ("Mean decrypt attempt (ms)", "-", lambda r: r["mean_decrypt_attempt_ms"]),
        ("Valid run", "True", lambda r: r["valid"]),
        ("H1 supported", "True", lambda r: r["hypothesis_supported"]),
    ]
    for name, exp, fn in spec:
        lines.append(f"| {name} | {exp} | " + " | ".join(str(fn(r)) for r in rows) + " |")
    for r in rows:
        if r.get("notes"):
            lines.append(f"\nNote (`{r['label']}`): {r['notes']}")

    md = EXP_DIR / "exp1_results.md"
    md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    say(f"Saved {md}")
    png = _chart(rows)
    if png:
        say(f"Saved {png}")


def _yn(value, yes: str, no: str) -> str:
    return "checked in console" if value is None else (yes if value else no)


def _chart(rows) -> Path | None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        say("matplotlib not installed: chart skipped (pip install -r experiments/requirements.txt)")
        return None

    ink, muted, grid, surface = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"
    present_c, readable_c = "#2a78d6", "#eb6834"   # categorical slots 1 and 2
    groups = ["Crypto-shredded\n(deleted)", "Control: SQL DELETE\n(deleted)", "Not deleted\n(encrypted)"]

    fig, axes = plt.subplots(1, len(rows), figsize=(6.4 * len(rows), 4.2), sharey=True, squeeze=False,
                             facecolor=surface)
    for ax, r in zip(axes[0], rows):
        present = [float(r["m1_encrypted_present_pct"]), float(r["m1_control_present_pct"]),
                   float(r.get("m1_positive_present_pct") or 100.0)]
        readable = [float(r["m2_decryptable_pct"]), float(r["m3_control_readable_pct"]),
                    float(r["m4_positive_decrypt_match_pct"])]
        x = range(len(groups))
        w = 0.36
        b1 = ax.bar([i - w / 2 - 0.01 for i in x], present, w, color=present_c, label="Row present in restored DB")
        b2 = ax.bar([i + w / 2 + 0.01 for i in x], readable, w, color=readable_c, label="Readable after restore")
        for bars in (b1, b2):
            for b in bars:
                h = b.get_height()
                ax.text(b.get_x() + b.get_width() / 2, h + 1.5, f"{h:g} %", ha="center", va="bottom",
                        fontsize=9, color=ink)
        ax.set_facecolor(surface)
        ax.set_xticks(list(x), groups, fontsize=9, color=ink)
        ax.set_ylim(0, 112)
        ax.set_yticks([0, 25, 50, 75, 100])
        ax.yaxis.grid(True, color=grid, linewidth=0.8)
        ax.set_axisbelow(True)
        for side in ("top", "right", "left"):
            ax.spines[side].set_visible(False)
        ax.spines["bottom"].set_color(muted)
        ax.tick_params(colors=muted, length=0)
        ax.set_title(f"Restore of snapshot {r['snapshot']}", fontsize=10, color=ink, loc="left")
    axes[0][0].set_ylabel("% of records", color=muted)
    handles, labels = axes[0][0].get_legend_handles_labels()
    fig.suptitle("Experiment 1: deleted records after snapshot restore", x=0.01, y=0.98, ha="left",
                 fontsize=12, color=ink)
    fig.legend(handles, labels, frameon=False, fontsize=9, ncol=2, loc="upper left",
               bbox_to_anchor=(0.01, 0.945), labelcolor=ink)
    fig.tight_layout(rect=(0, 0, 1, 0.9))
    png = EXP_DIR / "exp1_chart.png"
    fig.savefig(png, dpi=200, facecolor=surface)
    plt.close(fig)
    return png


### status
def cmd_status(args) -> None:
    if not PLAN_FILE.exists():
        say("Step 1 not done. Run: python -m experiments.exp1_snapshot prepare")
        return
    plan = common.load_json(PLAN_FILE)
    say(f"1 prepare  done {plan['prepared_at']}: {plan['sample_size']} to delete, "
        f"{plan['positive_control_size']} positive control, pre-check {plan['precheck']['readable_pct']} %")
    d = plan.get("deletion")
    if not d:
        say("2 snapshot / 3 delete: not done. Take snapshot ric-exp1-before, then run `delete`.")
        return
    say(f"3 delete   started {d['started_at']}, finished {d.get('finished_at', 'NOT FINISHED (use --resume)')}")
    if SUMMARY_CSV.exists():
        import csv
        with open(SUMMARY_CSV, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                say(f"5 check    {r['label']}: decryptable {r['m2_decryptable_pct']} %, "
                    f"valid {r['valid']}, H1 supported {r['hypothesis_supported']}")
    else:
        say("5 check: not done. Restore the snapshot, then run `check`.")


# ---------------------------------------------------------------------------
def main() -> None:
    p = argparse.ArgumentParser(description="Experiment 1: snapshot irrecoverability")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("prepare", help="pre-check all records and pick the random sample")
    a.add_argument("--sample", type=int, default=1000, help="records to delete (default 1000)")
    a.add_argument("--positive", type=int, default=1000, help="records kept as positive control")
    a.add_argument("--seed", type=int, default=2026)
    a.add_argument("--precheck", choices=["all", "sample"], default="all")
    a.add_argument("--workers", type=int, default=8)
    a.add_argument("--force", action="store_true", help="pick a new sample (only before deletion)")
    a.add_argument("--ignore-keystore", action="store_true", help=argparse.SUPPRESS)

    b = sub.add_parser("delete", help="crypto-shred + SQL-delete the sample (after the snapshot)")
    b.add_argument("--snapshot", action="append", required=True,
                   help="snapshot taken before deletion (repeat for several)")
    b.add_argument("--no-audit", action="store_true", help="skip the blockchain audit write")
    b.add_argument("--resume", action="store_true", help="finish an interrupted deletion")
    b.add_argument("--yes", action="store_true", help="skip the snapshot confirmation question")
    b.add_argument("--workers", type=int, default=8)

    c = sub.add_parser("check", help="measure M1-M6 on a restored copy")
    c.add_argument("--host", required=True, help="endpoint of the RESTORED instance")
    c.add_argument("--snapshot", required=True, help="name of the snapshot that was restored")
    c.add_argument("--label", help="name for this restore in the results (default: snapshot name)")
    c.add_argument("--dbname", help="database name if different from PGDATABASE")
    c.add_argument("--workers", type=int, default=8)

    sub.add_parser("report", help="results table (Markdown) + chart (PNG)")
    sub.add_parser("status", help="which steps are done")

    args = p.parse_args()
    {"prepare": cmd_prepare, "delete": cmd_delete, "check": cmd_check,
     "report": cmd_report, "status": cmd_status}[args.cmd](args)


if __name__ == "__main__":
    main()
