"""key-store integrity check"""

from __future__ import annotations

import argparse
import csv
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from . import config
from .decryption import dek_exists
from .deletion import ensure_deletion_log


def check_keys(*, conn=None, workers: int = 8) -> dict:
    own = conn is None
    conn = conn or config.pg_connect(read_only=True)
    t0 = time.perf_counter()
    try:
        ensure_deletion_log(conn)
        with conn.cursor() as cur:
            live = cur.execute("SELECT record_id::text, dek_id::text FROM personal_records").fetchall()
            logged = cur.execute("SELECT record_id::text, dek_id::text, audit_status FROM deletion_log").fetchall()
    finally:
        if own:
            conn.close()

    logged_ids = {r for r, _, _ in logged}
    live_ids = {r for r, _ in live}
    dek_ids = sorted({d for _, d in live} | {d for _, d, _ in logged})
    with ThreadPoolExecutor(max_workers=workers) as pool:
        present = dict(zip(dek_ids, pool.map(dek_exists, dek_ids)))

    problems = []
    for rid, did in live:
        if not present[did] and rid not in logged_ids:
            problems.append({"record_id": rid, "dek_id": did, "problem": "unexplained_key_loss"})
    for rid, did, status in logged:
        if present[did]:
            problems.append({"record_id": rid, "dek_id": did, "problem": "incomplete_deletion_key_present"})
        if rid in live_ids:
            problems.append({"record_id": rid, "dek_id": did, "problem": "interrupted_deletion_row_present"})
        if status == "pending":
            problems.append({"record_id": rid, "dek_id": did, "problem": "audit_pending"})

    kinds = ("unexplained_key_loss", "incomplete_deletion_key_present",
             "interrupted_deletion_row_present", "audit_pending")
    summary = {
        "live_records": len(live),
        "live_records_with_key": sum(1 for _, d in live if present[d]),
        "deleted_records_logged": len(logged),
        "deleted_records_key_gone": sum(1 for _, d, _ in logged if not present[d]),
        **{k: sum(1 for p in problems if p["problem"] == k) for k in kinds},
        "seconds": round(time.perf_counter() - t0, 1),
    }
    summary["ok"] = all(summary[k] == 0 for k in kinds)
    return {"summary": summary, "problems": problems}


def main() -> None:
    p = argparse.ArgumentParser(description="Key-store integrity check (read-only).")
    p.add_argument("--csv", help="write every problem (record_id, dek_id, problem) to this file")
    p.add_argument("--workers", type=int, default=8)
    args = p.parse_args()

    res = check_keys(workers=args.workers)
    s = res["summary"]
    print(f"Live records:                 {s['live_records']}  (key present: {s['live_records_with_key']})")
    print(f"Deleted records (log):        {s['deleted_records_logged']}  (key gone: {s['deleted_records_key_gone']})")
    print(f"Unexplained key loss:         {s['unexplained_key_loss']}   <- incident if > 0")
    print(f"Deletion incomplete (key):    {s['incomplete_deletion_key_present']}   -> re-run crypto_shred")
    print(f"Deletion interrupted (row):   {s['interrupted_deletion_row_present']}   -> re-run crypto_shred")
    print(f"Blockchain record pending:    {s['audit_pending']}   -> deletion.retry_pending_audits()")
    print(f"Result: {'OK' if s['ok'] else 'PROBLEMS FOUND'}  [{s['seconds']} s]")
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["record_id", "dek_id", "problem"])
            w.writeheader()
            w.writerows(res["problems"])
        print(f"Saved {args.csv}")
    sys.exit(0 if s["ok"] else 1)


if __name__ == "__main__":
    main()
