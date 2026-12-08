"""
Experiment 3: Check the records
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import queue
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from crypto_shredding import config, dataset, decryption, deletion

SKIP = {"record_id", "created_at", "dek_id", "encryption_nonce"}


class CannotCompare(Exception):
    """The original and decrypted records have no common fields to compare."""


def results_dir() -> Path:
    d = Path(os.environ.get("CS_RESULTS_DIR", "results")).expanduser() / "exp3_bystander"
    d.mkdir(parents=True, exist_ok=True)
    return d


def same(a, b) -> bool:
    return str(a).strip().lower() == str(b).strip().lower()


def compare(original: dict, decrypted: dict) -> list[str]:
    """Return the names of fields that differ."""
    fields = [k for k in original if k in decrypted and k not in SKIP]
    if len(fields) < 4:
        raise CannotCompare("Cannot line up the fields to compare.\n"
                           f"  original keys:  {sorted(original)}\n  decrypted keys: {sorted(decrypted)}")
    return [k for k in fields if not same(original[k], decrypted[k])]


def check_bystanders(originals: list[dict], conn) -> list[dict]:
    results = []
    for rec in originals:
        rid = rec["record_id"]
        try:
            bad = compare(rec, decryption.decrypt_record(rid, conn=conn))
            results.append({"record_id": rid, "ok": int(not bad), "problem": ",".join(bad)})
        except CannotCompare:
            raise
        except Exception as exc:
            results.append({"record_id": rid, "ok": 0, "problem": f"{type(exc).__name__}: {str(exc)[:100]}"})
    return results


def shred_all(ids: list[str], concurrency: int) -> int:
    """Crypto-shred the ids with several threads"""
    q = queue.Queue()
    for rid in ids:
        q.put(rid)
    failed = []
    lock = threading.Lock()

    def worker():
        conn = config.pg_connect()
        try:
            while True:
                try:
                    rid = q.get_nowait()
                except queue.Empty:
                    return
                try:
                    deletion.crypto_shred(rid, conn=conn, write_audit=False)
                except Exception as exc:
                    with lock:
                        failed.append((rid, f"{type(exc).__name__}: {str(exc)[:100]}"))
        finally:
            conn.close()

    threads = [threading.Thread(target=worker) for _ in range(concurrency)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return len(failed)


def bound_pct(n: int) -> float:
    return round(100 * (1 - 0.025 ** (1 / n)), 3) if n else float("nan")


def cmd_run(a) -> int:
    base_seed = a.seed or int(time.time() * 1000)
    out = results_dir()
    conn = config.pg_connect()
    reps, problems = [], []
    for rep in range(1, a.reps + 1):
        records = dataset.generate_records(a.victims + a.bystanders, seed=base_seed + rep)
        rep_load = dataset.load(records, target="encrypted", workers=8, verify=0)
        if rep_load["encrypted"]["inserted"] != len(records):
            raise RuntimeError(f"load problem: {rep_load['encrypted']}")
        # bystanders are spread evenly through the batch, the rest are victims (they are mixed together)
        bystanders = [r for i, r in enumerate(records) if i % (len(records) // a.bystanders or 1) == 0][:a.bystanders]
        keep_ids = {r["record_id"] for r in bystanders}
        victims = [r["record_id"] for r in records if r["record_id"] not in keep_ids]

        before = check_bystanders(bystanders, conn)
        if not all(r["ok"] for r in before):
            bad = [r for r in before if not r["ok"]][:3]
            raise RuntimeError(f"positive control failed BEFORE any deletion (comparison or load problem): {bad}")

        t0 = time.time()
        failed = shred_all(victims, a.concurrency)
        secs = time.time() - t0
        after = check_bystanders(bystanders, conn)
        ok_after = sum(r["ok"] for r in after)
        problems += [dict(r, rep=rep) for r in after if not r["ok"]]
        reps.append({"rep": rep, "victims": len(victims), "victims_failed_to_delete": failed,
                     "bystanders": len(bystanders), "intact_before": sum(r["ok"] for r in before),
                     "intact_after": ok_after, "delete_seconds": round(secs, 1)})
        print(f"  rep {rep}: victims {len(victims)} (failed {failed}) in {secs:.1f}s  |  "
              f"bystanders intact before {len(bystanders)}/{len(bystanders)}, after {ok_after}/{len(bystanders)}")
        if not a.keep:
            shred_all([r["record_id"] for r in bystanders], a.concurrency)
    conn.close()

    total = sum(r["bystanders"] for r in reps)
    intact = sum(r["intact_after"] for r in reps)
    summary = {"bystanders_total": total, "intact_after_deletions": intact,
               "accuracy_pct": round(100 * intact / total, 3) if total else None,
               "upper_bound_pct_if_zero_failures": bound_pct(total) if intact == total else None,
               "victims_total": sum(r["victims"] for r in reps),
               "victims_failed_to_delete": sum(r["victims_failed_to_delete"] for r in reps),
               "concurrency": a.concurrency, "reps": reps,
               "meta": {"started_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "host": socket.gethostname(), "base_seed": base_seed, "cleaned_up": not a.keep,
                        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}}
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    if problems:
        with open(out / "problems.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["rep", "record_id", "ok", "problem"])
            w.writeheader()
            w.writerows(problems)
    lines = ["# Experiment 3: records that were not deleted", "",
             "| Rep | Deleted (victims) | Left alone (bystanders) | Intact before | Intact after | Seconds |",
             "|---|---|---|---|---|---|"]
    for r in reps:
        lines.append(f"| {r['rep']} | {r['victims']} | {r['bystanders']} | {r['intact_before']} | "
                     f"{r['intact_after']} | {r['delete_seconds']} |")
    lines += ["", f"Total: {intact} of {total} bystander records decrypted to exactly their original data "
                  f"after {summary['victims_total']} concurrent crypto-shred deletes "
                  f"({summary['victims_failed_to_delete']} failed to delete)."]
    if intact == total:
        lines.append(f"95% upper bound on the failure rate: {summary['upper_bound_pct_if_zero_failures']}%.")
    (out / "report.md").write_text("\n".join(lines) + "\n")
    print("\n" + "\n".join(lines))
    print(f"\nWrote {out}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="exp3_bystander")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--reps", type=int, default=3)
    r.add_argument("--victims", type=int, default=600)
    r.add_argument("--bystanders", type=int, default=400)
    r.add_argument("--concurrency", type=int, default=8)
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--keep", action="store_true", help="do not delete the bystanders afterwards")
    r.set_defaults(func=cmd_run)
    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())