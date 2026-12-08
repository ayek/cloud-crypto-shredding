"""Prepare dataset for experiment"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import config, control, decryption, encryption
from .encryption import PII_FIELDS

### Generate records
def generate_records(count: int, seed: int | None = None) -> list[dict]:
    from faker import Faker

    fake = Faker()
    if seed is not None:
        Faker.seed(seed)
        fake.seed_instance(seed)
    now = datetime.now(timezone.utc).isoformat()
    return [{
        "record_id": fake.uuid4(),            # seeded -> reproducible ids
        "full_name": fake.name(),
        "email": fake.unique.email(),
        "date_of_birth": fake.date_of_birth(minimum_age=18, maximum_age=90).isoformat(),
        "address": fake.address().replace("\n", ", "),
        "dek_id": None,
        "consent_status": fake.boolean(chance_of_getting_true=90),
        "created_at": now,
    } for _ in range(count)]


def write_files(records: list[dict], base: str) -> list[str]:
    paths = [f"{base}.json", f"{base}.csv"]
    with open(paths[0], "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)
    with open(paths[1], "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(records[0].keys()))
        w.writeheader()
        w.writerows(records)
    return paths


### Status/ verification
def counts(*, conn=None) -> dict:
    tables = ("personal_records", "deletion_log", "personal_records_plain", "deletion_log_plain")
    own = conn is None
    conn = conn or config.pg_connect()
    out = {}
    try:
        with conn.cursor() as cur:
            for t in tables:
                cur.execute("SELECT to_regclass(%s) IS NOT NULL", (t,))
                if cur.fetchone()[0]:
                    out[t] = cur.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
                else:
                    out[t] = None
    finally:
        if own:
            conn.close()
    try:
        out["dynamodb_items_approx"] = config.dynamodb_client().describe_table(
            TableName=config.DEK_TABLE_NAME)["Table"]["ItemCount"]
    except Exception:
        out["dynamodb_items_approx"] = None
    return out


def verify_sample(source: list[dict], targets: tuple[str, ...], n: int, *, conn=None) -> dict:
    """Decrypt random records and compare with the source values."""
    sample = random.sample(source, min(n, len(source)))
    result = {"checked": len(sample), "encrypted_ok": 0, "plain_ok": 0, "problems": []}
    for rec in sample:
        rid = rec["record_id"]
        expected = encryption.prepare_record(rec)
        if "encrypted" in targets:
            try:
                got = decryption.decrypt_record(rid, conn=conn)
                if all(got[f] == expected[f] for f in PII_FIELDS):
                    result["encrypted_ok"] += 1
                else:
                    result["problems"].append(f"{rid}: decrypted values differ")
            except Exception as exc:
                result["problems"].append(f"{rid}: {type(exc).__name__}: {exc}")
        if "plain" in targets:
            try:
                got = control.get_record(rid, conn=conn)
                if all(str(got[f]) == str(expected[f]) for f in PII_FIELDS):
                    result["plain_ok"] += 1
                else:
                    result["problems"].append(f"{rid}: control values differ")
            except Exception as exc:
                result["problems"].append(f"{rid}: control {type(exc).__name__}: {exc}")
    return result


### Load data
def load(records: list[dict], *, target: str = "both", workers: int = 8, verify: int = 20) -> dict:
    targets = ("encrypted", "plain") if target == "both" else (target,)
    report = {"records": len(records), "target": target}
    conn = config.pg_connect()
    try:
        if "plain" in targets:
            t0 = time.perf_counter()
            r = control.insert_records(records, conn=conn)
            report["plain"] = {**r, "seconds": round(time.perf_counter() - t0, 2)}
            _print(f"Control (plaintext): inserted {r['inserted']}, skipped {r['skipped']}, "
                   f"failed {len(r['failed'])}  [{report['plain']['seconds']} s]")

        if "encrypted" in targets:
            t0 = time.perf_counter()
            last = [0.0]

            def progress(done, total):
                if time.perf_counter() - last[0] > 5 or done == total:
                    last[0] = time.perf_counter()
                    _print(f"  ... encrypted {done}/{total}")

            r = encryption.encrypt_and_insert_records(records, conn=conn, max_workers=workers,
                                                      progress=progress)
            secs = time.perf_counter() - t0
            report["encrypted"] = {"inserted": len(r["inserted"]), "skipped": len(r["skipped"]),
                                   "failed": r["failed"], "seconds": round(secs, 2),
                                   "records_per_second": round(len(r["inserted"]) / secs, 1) if secs else None}
            _print(f"Encrypted (KMS + DynamoDB + PostgreSQL): inserted {len(r['inserted'])}, "
                   f"skipped {len(r['skipped'])}, failed {len(r['failed'])}  "
                   f"[{report['encrypted']['seconds']} s, {report['encrypted']['records_per_second']} rec/s]")
            for f in r["failed"][:5]:
                _print(f"  FAILED {f['record_id']}: {f['error']}")

        if verify:
            v = verify_sample(records, targets, verify, conn=conn)
            report["verify"] = v
            _print(f"Read-back check on {v['checked']} random records: "
                   + (f"encrypted OK {v['encrypted_ok']}/{v['checked']}  " if "encrypted" in targets else "")
                   + (f"control OK {v['plain_ok']}/{v['checked']}" if "plain" in targets else ""))
            for p in v["problems"][:5]:
                _print(f"  PROBLEM {p}")
        report["counts"] = counts(conn=conn)
    finally:
        conn.close()
    return report


def _print(msg: str) -> None:
    print(msg, flush=True)


def _read_file(path: str) -> list[dict]:
    return encryption.load_dataset_file(path)


def main() -> None:
    p = argparse.ArgumentParser(description="Experiment dataset: generate, load, status.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="row counts in every table")

    g = sub.add_parser("generate", help="write a synthetic dataset to .json/.csv")
    g.add_argument("--count", type=int, required=True)
    g.add_argument("--seed", type=int, default=None)
    g.add_argument("--out", required=True, help="output base name, e.g. dataset_10k")

    l = sub.add_parser("load", help="load records into the encrypted path and/or control group")
    src = l.add_mutually_exclusive_group(required=True)
    src.add_argument("--file", help="dataset .json or .csv")
    src.add_argument("--generate", type=int, metavar="N", help="generate N records on the fly")
    l.add_argument("--seed", type=int, default=None, help="seed for --generate (reproducible)")
    l.add_argument("--limit", type=int, default=None, help="only the first N records of --file")
    l.add_argument("--target", choices=["both", "encrypted", "plain"], default="both")
    l.add_argument("--workers", type=int, default=8, help="parallel KMS calls")
    l.add_argument("--verify", type=int, default=20, help="records to read back and compare (0 = skip)")
    l.add_argument("--report", help="also save the load report as JSON to this file")

    args = p.parse_args()
    if args.cmd == "status":
        for k, v in counts().items():
            label = "(table missing)" if v is None else v
            _print(f"  {k:<26} {label}")
        _print("  (DynamoDB count is AWS's estimate, refreshed about every 6 hours)")
        return

    if args.cmd == "generate":
        recs = generate_records(args.count, args.seed)
        for path in write_files(recs, args.out):
            _print(f"Wrote {path}")
        return

    if args.generate:
        _print(f"Generating {args.generate} synthetic records (seed={args.seed}) ...")
        records = generate_records(args.generate, args.seed)
    else:
        records = _read_file(args.file)
        if args.limit:
            records = records[: args.limit]
    _print(f"Loading {len(records)} records into: {args.target}")
    report = load(records, target=args.target, workers=args.workers, verify=args.verify)
    _print("\nTable counts now:")
    for k, v in report["counts"].items():
        _print(f"  {k:<26} {v}")
    if args.report:
        Path(args.report).write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        _print(f"Report saved to {args.report}")
    if report.get("verify", {}).get("problems"):
        sys.exit(1)


if __name__ == "__main__":
    main()
