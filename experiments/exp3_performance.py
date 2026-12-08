"""
Experiment 3: performance overhead of crypto-shredding vs. standard SQL DELETE
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import queue
import random
import socket
import statistics
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ARMS = {
    "A_sql_delete": "A  plain SQL DELETE (baseline)",
    "B_shred_noaudit": "B  crypto-shred, no audit (diagnostic)",
    "C_shred_audit": "C  crypto-shred + blockchain audit, uncoordinated writers (headline)",
    "D_shred_audit_serial": "D  crypto-shred + blockchain audit, single serialised audit writer",
}
STEP_NAMES = ("_delete_dek_item", "fetch_dek_item", "_log_and_delete_row", "_write_audit")
STEP_COLS = {"_delete_dek_item": "dek_delete_ms", "fetch_dek_item": "dek_verify_ms",
             "_log_and_delete_row": "pg_ms", "_write_audit": "audit_ms"}
THRESHOLD_PCT = 20.0

_tls = threading.local()


### helpers
def results_dir() -> Path:
    d = Path(os.environ.get("CS_RESULTS_DIR", "results")).expanduser() / "exp3"
    d.mkdir(parents=True, exist_ok=True)
    return d


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def pct(sorted_vals: list[float], p: float) -> float:
    """Nearest-rank percentile."""
    if not sorted_vals:
        return float("nan")
    k = max(1, math.ceil(p / 100 * len(sorted_vals)))
    return sorted_vals[k - 1]


def install_step_timers() -> list[str]:
    """Internal steps of crypto_shred"""
    from crypto_shredding import deletion

    missing = []
    for name in STEP_NAMES:
        orig = getattr(deletion, name, None)
        if orig is None:
            missing.append(name)
            continue

        def make(orig, name):
            def wrapper(*a, **k):
                t = time.perf_counter()
                try:
                    return orig(*a, **k)
                finally:
                    d = getattr(_tls, "steps", None)
                    if d is not None:
                        d[name] = d.get(name, 0.0) + (time.perf_counter() - t) * 1000
            return wrapper

        setattr(deletion, name, make(orig, name))
    return missing


_audit_lock = threading.Lock()


def install_serial_audit() -> bool:
    """Measure time taking to wwite the audit record"""
    try:
        from crypto_shredding import audit
        orig = audit.write_deletion_hash
    except Exception:
        return False

    def wrapper(*a, **k):
        if getattr(_tls, "serial", False):
            with _audit_lock:
                return orig(*a, **k)
        return orig(*a, **k)

    audit.write_deletion_hash = wrapper
    return True


def chain_block() -> int | None:
    try:
        from crypto_shredding import audit
        return int(audit.get_contract().w3.eth.block_number)
    except Exception:
        return None


def make_records(n: int, seed: int, arm: str) -> list[str]:
    """Create fresh synthetic records and returns ids"""
    from crypto_shredding import dataset

    records = dataset.generate_records(n, seed=seed)
    target = "plain" if arm == "A_sql_delete" else "encrypted"
    rep = dataset.load(records, target=target, workers=8, verify=0)
    got = rep[target]["inserted"]
    if got != n:
        raise RuntimeError(f"expected {n} inserted ({target}), got {got}; "
                           f"failed={rep[target].get('failed')}")
    return [r["record_id"] for r in records]


def delete_fn(arm: str):
    from crypto_shredding import control, deletion
    if arm == "A_sql_delete":
        return lambda rid, conn: control.sql_delete(rid, conn=conn, log=True)
    if arm == "B_shred_noaudit":
        return lambda rid, conn: deletion.crypto_shred(rid, conn=conn, write_audit=False)
    return lambda rid, conn: deletion.crypto_shred(rid, conn=conn, write_audit=True)  # C and D


def timed_run(arm: str, ids: list[str], concurrency: int) -> tuple[list[dict], float]:
    """Delete ids with concurrency threads"""
    from crypto_shredding import config

    fn = delete_fn(arm)
    q: queue.Queue = queue.Queue()
    for rid in ids:
        q.put(rid)
    rows: list[dict] = []
    lock = threading.Lock()
    ready = threading.Barrier(concurrency + 1)
    start = threading.Event()

    def worker():
        conn = config.pg_connect()
        try:
            ready.wait()
            start.wait()
            while True:
                try:
                    rid = q.get_nowait()
                except queue.Empty:
                    break
                _tls.steps = {}
                _tls.serial = (arm == "D_shred_audit_serial")
                t0 = time.perf_counter()
                ok, err = True, ""
                try:
                    fn(rid, conn)
                except Exception as exc:  # recorded, not fatal
                    ok, err = False, f"{type(exc).__name__}: {exc}"[:200]
                ms = (time.perf_counter() - t0) * 1000
                row = {"record_id": rid, "ok": int(ok), "error": err, "total_ms": ms}
                for s, col in STEP_COLS.items():
                    row[col] = _tls.steps.get(s, 0.0)
                with lock:
                    rows.append(row)
        finally:
            conn.close()

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(concurrency)]
    for t in threads:
        t.start()
    ready.wait()                      # all connections open
    t0 = time.perf_counter()
    start.set()
    for t in threads:
        t.join()
    wall = time.perf_counter() - t0
    return rows, wall


### run
def cmd_run(a) -> int:
    out = results_dir()
    if a.seed is None:
        a.seed = int(time.time()) * 1000      # recorded in meta.json
    if a.smoke:
        a.n, a.concurrency, a.repeats, a.warmup = 10, [1, 2], 1, 3
    arms = [x for x in ARMS if not (a.no_diagnostic and x == "B_shred_noaudit")]
    if a.no_audit_arm:
        arms = [x for x in arms if not x.startswith(("C_", "D_"))]
    if a.no_serial_arm:
        arms = [x for x in arms if x != "D_shred_audit_serial"]

    missing = install_step_timers()
    if "D_shred_audit_serial" in arms and not install_serial_audit():
        print("WARNING: could not wrap audit.write_deletion_hash; arm D skipped")
        arms = [x for x in arms if x != "D_shred_audit_serial"]
    if missing:
        print(f"WARNING: could not wrap {missing} (step split will be incomplete)")

    meta = {"started": now_iso(), "host": socket.gethostname(), "args": vars(a),
            "arms": arms, "threshold_pct": THRESHOLD_PCT, "block_start": chain_block()}
    print(f"Experiment 3 -> {out}\n  arms={arms} concurrency={a.concurrency} "
          f"n={a.n} repeats={a.repeats} warmup={a.warmup}")
    print(f"  audit chain block at start: {meta['block_start']}")

    rng = random.Random(a.seed)
    seed_ctr = a.seed

    def next_seed() -> int:
        nonlocal seed_ctr
        seed_ctr += 1
        return seed_ctr

    if a.warmup:
        print("Warm-up (not recorded) ...")
        for arm in arms:
            ids = make_records(a.warmup, next_seed(), arm)
            timed_run(arm, ids, 1)

    ops_path = out / "ops.csv"
    ids_path = out / "ids.csv"
    new_file = not ops_path.exists()
    cols = ["arm", "concurrency", "repeat", "record_id", "ok", "error", "total_ms",
            *STEP_COLS.values()]
    with open(ops_path, "a", newline="") as fo, open(ids_path, "a", newline="") as fi, \
            open(out / "runs.csv", "a", newline="") as fr:
        wo = csv.DictWriter(fo, fieldnames=cols)
        wi = csv.writer(fi)
        wr = csv.writer(fr)
        if new_file:
            wo.writeheader()
            wi.writerow(["arm", "concurrency", "repeat", "record_id"])
            wr.writerow(["arm", "concurrency", "repeat", "n", "ok", "wall_s", "started"])
        for rep in range(1, a.repeats + 1):
            for c in a.concurrency:
                order = arms[:]
                rng.shuffle(order)            # remove order/drift bias
                for arm in order:
                    ids = make_records(a.n, next_seed(), arm)
                    for rid in ids:
                        wi.writerow([arm, c, rep, rid])
                    fi.flush()
                    started = now_iso()
                    rows, wall = timed_run(arm, ids, c)
                    ok = sum(r["ok"] for r in rows)
                    for r in rows:
                        wo.writerow({"arm": arm, "concurrency": c, "repeat": rep, **r})
                    wr.writerow([arm, c, rep, len(ids), ok, f"{wall:.3f}", started])
                    fo.flush()
                    fr.flush()
                    mean = statistics.fmean(r["total_ms"] for r in rows)
                    print(f"  rep {rep} c={c:<2} {arm:<16} ok {ok}/{len(ids)} "
                          f"mean {mean:7.2f} ms  {ok / wall:7.1f} ops/s")

    meta["block_end"] = chain_block()
    meta["finished"] = now_iso()
    (out / "meta.json").write_text(json.dumps(meta, indent=2, default=str))
    print(f"Audit chain blocks used by this benchmark: {meta['block_start']} -> {meta['block_end']}")
    return cmd_report(a)


### report
def load_ops(out: Path):
    ops = []
    with open(out / "ops.csv", newline="") as f:
        for r in csv.DictReader(f):
            r["concurrency"] = int(r["concurrency"])
            r["repeat"] = int(r["repeat"])
            r["ok"] = int(r["ok"])
            for k in ("total_ms", *STEP_COLS.values()):
                r[k] = float(r[k])
            ops.append(r)
    runs = {}
    with open(out / "runs.csv", newline="") as f:
        for r in csv.DictReader(f):
            runs[(r["arm"], int(r["concurrency"]), int(r["repeat"]))] = (int(r["ok"]), float(r["wall_s"]))
    return ops, runs


def cmd_report(a) -> int:
    out = results_dir()
    ops, runs = load_ops(out)
    cells = sorted({(o["arm"], o["concurrency"]) for o in ops})
    stats = {}
    for arm, c in cells:
        sel = [o for o in ops if o["arm"] == arm and o["concurrency"] == c]
        good = sorted(o["total_ms"] for o in sel if o["ok"])
        tps = [ok / wall for (a_, c_, _), (ok, wall) in runs.items() if a_ == arm and c_ == c and wall > 0]
        s = {"n": len(sel), "ok": len(good), "errors": len(sel) - len(good),
             "mean": statistics.fmean(good) if good else float("nan"),
             "median": pct(good, 50), "p95": pct(good, 95), "p99": pct(good, 99),
             "tps": statistics.fmean(tps) if tps else float("nan"),
             "tps_min": min(tps) if tps else float("nan"), "tps_max": max(tps) if tps else float("nan")}
        for col in STEP_COLS.values():
            vals = [o[col] for o in sel if o["ok"]]
            s[col] = statistics.fmean(vals) if vals else float("nan")
        stats[(arm, c)] = s

    L = ["# Experiment 3 -- performance overhead", "",
         f"Source: `{out}` (generated {now_iso()}). Latency = per-delete wall time in ms, "
         "pooled over repeats; throughput = successful deletes per second (mean of repeats).", "",
         "## Latency and throughput", "",
         "| Arm | Conc. | N | Errors | Mean ms | Median | p95 | p99 | Ops/s |",
         "|---|---|---|---|---|---|---|---|---|"]
    for (arm, c), s in stats.items():
        L.append(f"| {arm} | {c} | {s['n']} | {s['errors']} | {s['mean']:.2f} | {s['median']:.2f} | "
                 f"{s['p95']:.2f} | {s['p99']:.2f} | {s['tps']:.1f} |")

    L += ["", f"## Overhead vs plain SQL DELETE (pre-stated threshold: <= {THRESHOLD_PCT:.0f}% latency increase)", "",
          "| Arm | Conc. | Baseline mean ms | Arm mean ms | Abs. increase ms | Latency increase % | Throughput reduction % | <= threshold? |",
          "|---|---|---|---|---|---|---|---|"]
    for (arm, c), s in stats.items():
        if arm == "A_sql_delete" or ("A_sql_delete", c) not in stats:
            continue
        base = stats[("A_sql_delete", c)]
        inc = (s["mean"] - base["mean"]) / base["mean"] * 100
        red = (base["tps"] - s["tps"]) / base["tps"] * 100
        L.append(f"| {arm} | {c} | {base['mean']:.2f} | {s['mean']:.2f} | {s['mean'] - base['mean']:.2f} | "
                 f"{inc:.1f} | {red:.1f} | {'PASS' if inc <= THRESHOLD_PCT else 'FAIL'} |")

    L += ["", "## Where the time goes (mean ms per delete, successful ops)", "",
          "| Arm | Conc. | DynamoDB delete | DynamoDB verify | PostgreSQL tx | Audit (Ganache) | Other |",
          "|---|---|---|---|---|---|---|"]
    for (arm, c), s in stats.items():
        if arm == "A_sql_delete":
            continue
        parts = sum(s[col] for col in STEP_COLS.values())
        L.append(f"| {arm} | {c} | {s['dek_delete_ms']:.2f} | {s['dek_verify_ms']:.2f} | "
                 f"{s['pg_ms']:.2f} | {s['audit_ms']:.2f} | {s['mean'] - parts:.2f} |")

    errs = [o for o in ops if not o["ok"]]
    L += ["", f"Failed operations: {len(errs)}"]
    for e in errs[:5]:
        L.append(f"- {e['arm']} c={e['concurrency']}: {e['error']}")
    text = "\n".join(L) + "\n"
    (out / "report.md").write_text(text)
    print("\n" + text)
    print(f"Wrote {out / 'report.md'}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="exp3_performance")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the benchmark (creates + deletes synthetic records)")
    r.add_argument("--n", type=int, default=300, help="records per (arm, concurrency, repeat)")
    r.add_argument("--concurrency", type=int, nargs="+", default=[1, 4, 8])
    r.add_argument("--repeats", type=int, default=3)
    r.add_argument("--warmup", type=int, default=20, help="unrecorded warm-up deletes per arm")
    r.add_argument("--seed", type=int, default=None,
                   help="base seed (default: time-based, so runs never reuse record ids)")
    r.add_argument("--smoke", action="store_true", help="tiny run to test the plumbing")
    r.add_argument("--no-diagnostic", action="store_true", help="skip arm B (no-audit)")
    r.add_argument("--no-serial-arm", action="store_true", help="skip arm D (serialised audit writer)")
    r.add_argument("--no-audit-arm", action="store_true", help="skip arm C (audit) -- for debugging only")
    r.set_defaults(func=cmd_run)
    s = sub.add_parser("report", help="rebuild report.md from saved results")
    s.set_defaults(func=cmd_report)
    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())