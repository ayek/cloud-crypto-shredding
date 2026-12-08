"""
Experiment 3, Part D: read and write overhead of encryption
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import queue
import random
import socket
import statistics
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_shredding import config, control, dataset, decryption, deletion, encryption

ARMS = ("plain", "encrypted")
OPS = ("write", "read")
SCHEMA = "exp3_rw"
NONCE_LEN = 12
FIELDS = tuple(decryption.PII_FIELDS)


def results_dir() -> Path:
    d = Path(os.environ.get("CS_RESULTS_DIR", "results")).expanduser() / "exp3_readwrite"
    d.mkdir(parents=True, exist_ok=True)
    return d


def pct(sorted_vals, p):
    if not sorted_vals:
        return float("nan")
    k = max(1, -(-int(p * len(sorted_vals)) // 100))  # nearest rank
    return sorted_vals[k - 1]


def same(a, b) -> bool:
    return str(a).strip().lower() == str(b).strip().lower()


### D1: the real pipeline
def d1_write(arm, rec, conn):
    if arm == "plain":
        # ccounts the whole table before and after each insert
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(control._INSERT_SQL, encryption.prepare_record(rec))
                return cur.rowcount == 1
    encryption.encrypt_and_insert_record(rec, conn=conn)
    return True


def d1_read(arm, rec, conn):
    rid = rec["record_id"]
    if arm == "plain":
        got = control.get_record(rid, conn=conn)
    else:
        got = decryption.decrypt_record(rid, conn=conn)
    return same(got["full_name"], rec["full_name"])


def d1_cleanup(recs, conc):
    """Remove the records D1 created. Returns the number of failures."""
    bad = 0
    for arm in ARMS:
        def fn(rec, conn, arm=arm):
            if arm == "plain":
                control.sql_delete(rec["record_id"], conn=conn, log=False)
            else:
                deletion.crypto_shred(rec["record_id"], conn=conn, write_audit=False)
            return True
        rows, _ = timed(fn, recs, conc, config.pg_connect)
        bad += sum(1 for r in rows if not r[1])
    return bad


### D2: AES only, key in memory
def d2_setup(conn):
    conn.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")
    conn.execute(f"CREATE SCHEMA {SCHEMA}")
    conn.execute(f"CREATE TABLE {SCHEMA}.plain (LIKE public.personal_records_plain INCLUDING ALL)")
    conn.execute(f"CREATE TABLE {SCHEMA}.enc (LIKE public.personal_records INCLUDING ALL)")
    conn.commit()


def d2_truncate(conn):
    conn.execute(f"TRUNCATE {SCHEMA}.plain, {SCHEMA}.enc")
    conn.commit()


def d2_write(arm, rec, conn, aead):
    rid = str(rec["record_id"])
    v = {f: str(rec[f]) for f in FIELDS}
    if arm == "plain":
        conn.execute(
            f"INSERT INTO {SCHEMA}.plain (record_id, full_name, email, date_of_birth, address) "
            "VALUES (%s::uuid, %s, %s, %s::date, %s)",
            (rid, v["full_name"], v["email"], v["date_of_birth"], v["address"]))
    else:
        base = os.urandom(NONCE_LEN)
        ct = {}
        for i, f in enumerate(FIELDS):
            ct[f] = aead.encrypt(encryption.derive_field_nonce(base, i), v[f].encode("utf-8"),
                                 encryption.field_aad(rid, f))
        conn.execute(
            f"INSERT INTO {SCHEMA}.enc (record_id, full_name, email, date_of_birth, address, "
            "encryption_nonce, dek_id) VALUES (%s::uuid, %s, %s, %s, %s, %s, %s::uuid)",
            (rid, ct["full_name"], ct["email"], ct["date_of_birth"], ct["address"], base, str(uuid.uuid4())))
    conn.commit()
    return True


def d2_read(arm, rec, conn, aead):
    rid = str(rec["record_id"])
    table = "plain" if arm == "plain" else "enc"
    extra = "" if arm == "plain" else ", encryption_nonce"
    row = conn.execute(f"SELECT full_name, email, date_of_birth, address{extra} "
                       f"FROM {SCHEMA}.{table} WHERE record_id = %s::uuid", (rid,)).fetchone()
    conn.commit()
    got = dict(zip(("full_name", "email", "date_of_birth", "address"), row))
    if arm == "encrypted":
        base = bytes(row[4])
        for i, f in enumerate(FIELDS):
            got[f] = aead.decrypt(encryption.derive_field_nonce(base, i), bytes(got[f]),
                                  encryption.field_aad(rid, f)).decode("utf-8")
    return same(got["full_name"], rec["full_name"])


### timing
def timed(fn, items, conc, make_conn):
    """Run fn(item, conn) over items with conc threads"""
    q = queue.Queue()
    for it in items:
        q.put(it)
    rows, lock, go = [], threading.Lock(), threading.Event()
    conns = [make_conn() for _ in range(conc)]

    def worker(conn):
        go.wait()
        while True:
            try:
                it = q.get_nowait()
            except queue.Empty:
                return
            ok, err = True, ""
            t0 = time.perf_counter()
            try:
                ok = bool(fn(it, conn))
            except Exception as exc:
                ok, err = False, f"{type(exc).__name__}: {str(exc)[:120]}"
            ms = (time.perf_counter() - t0) * 1000
            with lock:
                rows.append((ms, ok, err))

    threads = [threading.Thread(target=worker, args=(c,)) for c in conns]
    for t in threads:
        t.start()
    t0 = time.perf_counter()
    go.set()
    for t in threads:
        t.join()
    wall = time.perf_counter() - t0
    for c in conns:
        c.close()
    return rows, wall


def one_run(variant, conc, rep, a, seed, aead, ops, runs, problems):
    recs = dataset.generate_records(a.n + a.warmup, seed=seed)
    warm, test = recs[:a.warmup], recs[a.warmup:]
    rng = random.Random(seed)
    if variant == "D1":
        wr = lambda arm, rec, conn: d1_write(arm, rec, conn)
        rd = lambda arm, rec, conn: d1_read(arm, rec, conn)
    else:
        wr = lambda arm, rec, conn: d2_write(arm, rec, conn, aead)
        rd = lambda arm, rec, conn: d2_read(arm, rec, conn, aead)
    for op, fn in (("write", wr), ("read", rd)):
        arms = list(ARMS)
        rng.shuffle(arms)
        for arm in arms:
            f = lambda rec, conn, arm=arm, fn=fn: fn(arm, rec, conn)
            if a.warmup:
                timed(f, warm, conc, config.pg_connect)
            items = list(test)
            if op == "read":
                rng.shuffle(items)
            rows, wall = timed(f, items, conc, config.pg_connect)
            good = [r[0] for r in rows if r[1]]
            for ms, ok, err in rows:
                ops.append({"variant": variant, "op": op, "arm": arm, "conc": conc, "rep": rep,
                            "ms": round(ms, 3), "ok": int(ok)})
                if not ok and len(problems) < 10:
                    problems.append(f"{variant} {op} {arm}: {err or 'check failed (wrong or missing data)'}")
            runs.append({"variant": variant, "op": op, "arm": arm, "conc": conc, "rep": rep,
                         "n_ok": len(good), "n_failed": len(rows) - len(good), "wall_s": round(wall, 3),
                         "mean_ms": round(statistics.fmean(good), 3) if good else None})
    if variant == "D1":
        bad = d1_cleanup(recs, 8)
        if bad:
            problems.append(f"D1 cleanup: {bad} records were not removed")
    else:
        c = config.pg_connect()
        d2_truncate(c)
        c.close()


### summary
def summarise(ops, runs):
    cells = []
    keys = sorted({(o["variant"], o["op"], o["conc"]) for o in ops},
                  key=lambda k: (k[0], OPS.index(k[1]), k[2]))
    for variant, op, conc in keys:
        cell = {"variant": variant, "op": op, "conc": conc}
        for arm in ARMS:
            ms = sorted(o["ms"] for o in ops if (o["variant"], o["op"], o["conc"], o["arm"]) == (variant, op, conc, arm) and o["ok"])
            rr = [r for r in runs if (r["variant"], r["op"], r["conc"], r["arm"]) == (variant, op, conc, arm)]
            if not ms:
                cell[arm] = {"n": 0, "failed": sum(r["n_failed"] for r in rr)}
                cell["error"] = f"every {arm} operation failed"
                continue
            cell[arm] = {"n": len(ms), "failed": sum(r["n_failed"] for r in rr),
                         "mean": round(statistics.fmean(ms), 3), "median": round(pct(ms, 50), 3),
                         "p95": round(pct(ms, 95), 3), "p99": round(pct(ms, 99), 3),
                         "ops_per_s": round(statistics.fmean(r["n_ok"] / r["wall_s"] for r in rr), 1)}
        if cell.get("error"):
            cells.append(cell)
            continue
        p, e = cell["plain"], cell["encrypted"]
        cell["latency_overhead_pct"] = round(100 * (e["mean"] / p["mean"] - 1), 1)
        cell["throughput_change_pct"] = round(100 * (e["ops_per_s"] / p["ops_per_s"] - 1), 1)
        per_rep = []
        for rep in sorted({r["rep"] for r in runs}):
            m = {r["arm"]: r["mean_ms"] for r in runs if (r["variant"], r["op"], r["conc"], r["rep"]) == (variant, op, conc, rep)}
            if m.get("plain") and m.get("encrypted"):
                per_rep.append(round(100 * (m["encrypted"] / m["plain"] - 1), 1))
        cell["per_repeat_overhead_pct"] = per_rep
        cell["valid"] = p["failed"] == 0 and e["failed"] == 0
        cell["within_20pct"] = cell["latency_overhead_pct"] <= 20
        cell["within_8pct"] = cell["latency_overhead_pct"] <= 8
        cells.append(cell)
    return cells


def verdict(c, key):
    if not c["valid"]:
        return "INVALID"
    return "PASS" if c[key] else "FAIL"


def write_report(out, cells, meta):
    names = {"D1": "D1 full path (AES + KMS + DynamoDB + PostgreSQL)", "D2": "D2 AES only (key in memory, scratch tables)"}
    lines = ["# Experiment 3, Part D: read and write overhead of encryption", "",
             f"{meta['n']} operations per run, {meta['reps']} repeats, pre-stated threshold 20% (CA2), reference figure 8% (Kokkonis et al., 2019).",
             "Latency overhead = encrypted mean / plain mean - 1. Throughput change = encrypted ops/s / plain ops/s - 1.",
             "INVALID = at least one operation failed in that cell, so the numbers are not used.", ""]
    for variant in ("D1", "D2"):
        cs = [c for c in cells if c["variant"] == variant]
        if not cs:
            continue
        lines += [f"## {names[variant]}", "",
                  "| Operation | Clients | Plain mean ms | Encrypted mean ms | Latency overhead | Per repeat | Plain ops/s | Encrypted ops/s | Throughput change | <= 20% | <= 8% | Failed (plain/enc) |",
                  "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for c in cs:
            if c.get("error"):
                lines.append(f"| {c['op']} | {c['conc']} | {c['error']} (see PROBLEMS) | | | | | | | | | |")
                continue
            p, e = c["plain"], c["encrypted"]
            lines.append(f"| {c['op']} | {c['conc']} | {p['mean']} | {e['mean']} | {c['latency_overhead_pct']:+}% | "
                         f"{', '.join(f'{x:+}%' for x in c['per_repeat_overhead_pct'])} | {p['ops_per_s']} | {e['ops_per_s']} | "
                         f"{c['throughput_change_pct']:+}% | {verdict(c, 'within_20pct')} | "
                         f"{verdict(c, 'within_8pct')} | {p['failed']}/{e['failed']} |")
        lines.append("")
    (out / "report.md").write_text("\n".join(lines) + "\n")
    return "\n".join(lines)


### main
def cmd_run(a) -> int:
    if a.quick:
        a.n, a.reps, a.warmup, a.concurrency = 10, 1, 2, [1, 2]
    base_seed = a.seed or int(time.time() * 1000)
    out = results_dir()
    aead = AESGCM(AESGCM.generate_key(bit_length=256))
    variants = [v.upper() for v in a.variants]
    if "D2" in variants:
        c = config.pg_connect()
        d2_setup(c)
        c.close()
    ops, runs, problems, started = [], [], [], datetime.now(timezone.utc).isoformat(timespec="seconds")
    k = 0
    for rep in range(1, a.reps + 1):
        for conc in a.concurrency:
            for variant in variants:
                k += 1
                t0 = time.time()
                one_run(variant, conc, rep, a, base_seed + k, aead, ops, runs, problems)
                print(f"  rep {rep} clients {conc} {variant} done in {time.time() - t0:.0f}s")
    if "D2" in variants and not a.keep_schema:
        c = config.pg_connect()
        c.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")
        c.commit()
        c.close()

    with open(out / "ops.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["variant", "op", "arm", "conc", "rep", "ms", "ok"])
        w.writeheader()
        w.writerows(ops)
    with open(out / "runs.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(runs[0].keys()))
        w.writeheader()
        w.writerows(runs)
    if problems:
        print("\nPROBLEMS (first 10):")
        for p in problems:
            print("  -", p)
    cells = summarise(ops, runs)
    meta = {"started_utc": started, "host": socket.gethostname(), "base_seed": base_seed, "n": a.n,
            "reps": a.reps, "concurrency": a.concurrency, "warmup": a.warmup, "variants": variants,
            "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "schema_dropped": ("D2" in variants and not a.keep_schema),
            "plain_write": "control._INSERT_SQL directly (no count queries)"}
    (out / "summary.json").write_text(json.dumps({"meta": meta, "cells": cells, "problems": problems}, indent=2))
    text = write_report(out, cells, meta)
    print("\n" + text)
    print(f"\nWrote {out}")
    return 0 if not problems else 2


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="exp3_readwrite")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--n", type=int, default=300, help="timed operations per run")
    r.add_argument("--reps", type=int, default=3)
    r.add_argument("--concurrency", type=int, nargs="+", default=[1, 4, 8])
    r.add_argument("--warmup", type=int, default=10, help="unrecorded operations before each timed phase")
    r.add_argument("--variants", nargs="+", default=["d1", "d2"])
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--quick", action="store_true", help="tiny test run")
    r.add_argument("--keep-schema", action="store_true", help="do not drop schema exp3_rw at the end")
    r.set_defaults(func=cmd_run)
    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
