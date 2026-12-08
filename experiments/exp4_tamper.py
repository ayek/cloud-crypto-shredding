"""
Experiment 4, method 2: controlled modification attempts
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import socket
import statistics
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from crypto_shredding import audit, config


def results_dir() -> Path:
    d = Path(os.environ.get("CS_RESULTS_DIR", "results")).expanduser() / "exp4_tamper"
    d.mkdir(parents=True, exist_ok=True)
    return d


def check_safe() -> list[str]:
    problems = []
    url = config.GANACHE_URL.rstrip("/")
    if os.environ.get("CS_GANACHE_URL") is None or url.endswith(":8545"):
        problems.append(f"CS_GANACHE_URL is '{url}'. Use the second instance, e.g. http://127.0.0.1:8546")
    if not os.environ.get("CS_STATE_DIR"):
        problems.append("CS_STATE_DIR is not set (the live deployments file would be used).")
    if config.AUDIT_CONTRACT_ADDRESS:
        problems.append("CS_AUDIT_CONTRACT_ADDRESS is set; unset it for this run.")
    if not problems:
        blocks = audit.get_web3().eth.block_number
        if blocks > 5:
            problems.append(f"The chain already has {blocks} blocks. Restart the second Ganache for a clean run.")
    return problems


def attempt_from_other_account(contract, w3, other, record_key):
    """Same overwrite as attempt A, but sent from a different unlocked account"""
    forged = "0x" + hashlib.sha256(b"other-account-" + record_key.encode()).hexdigest()
    try:
        tx = contract.functions.recordDeletion(record_key, forged, "forged-by-other-account").transact(
            {"from": other, "gas": 200_000})
        receipt = w3.eth.wait_for_transaction_receipt(tx, timeout=30)
        return receipt["status"] == 0, "mined with status 0 (reverted)" if receipt["status"] == 0 \
            else "UNEXPECTED: transaction succeeded"
    except Exception as exc:
        return True, f"node rejected transaction: {str(exc)[:150]}"


def cmd_run(a) -> int:
    problems = check_safe()
    if problems:
        print("NOT RUNNING:")
        for p in problems:
            print("  -", p)
        return 1

    w3 = audit.get_web3()
    accounts = w3.eth.accounts
    other = accounts[1] if len(accounts) > 1 else None
    print(f"Second chain: {config.GANACHE_URL}   accounts: {len(accounts)}   N={a.n}")

    rows, contract, started = [], None, datetime.now(timezone.utc).isoformat(timespec="seconds")
    for i in range(a.n):
        rid, did = str(uuid.uuid4()), str(uuid.uuid4())
        when = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        w = audit.write_deletion_hash(rid, did, when)
        if contract is None:
            contract = audit.get_contract(deploy_if_missing=False)
        key = w["record_key"]
        before = contract.functions.getDeletion(key).call()

        t0 = time.perf_counter()
        report = audit.tamper_test(rid, did, w["deleted_at"], w["tx_hash"])
        tamper_ms = (time.perf_counter() - t0) * 1000

        if other:
            ok_e, detail_e = attempt_from_other_account(contract, w3, other, key)
        else:
            ok_e, detail_e = False, "no second account available"
        after = contract.functions.getDeletion(key).call()

        row = {"record_id": rid, "tx_hash": w["tx_hash"]}
        for name, value in report.items():
            if isinstance(value, dict) and "passed" in value:
                row[name] = int(bool(value["passed"]))
        row["other_account_overwrite"] = int(ok_e)
        row["entry_unchanged"] = int(before == after)
        row["tamper_rejected_overall"] = int(bool(report.get("tamper_rejected")) and ok_e and before == after)
        row["tamper_test_ms"] = round(tamper_ms, 2)
        row["detail_other_account"] = detail_e
        rows.append(row)
        if (i + 1) % 25 == 0:
            print(f"  {i + 1}/{a.n}")

    entry_count = contract.functions.entryCount().call()
    out = results_dir()
    cols = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    with open(out / "attempts.csv", "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=cols, restval="")
        wr.writeheader()
        wr.writerows(rows)

    attempt_cols = [c for c in cols if c not in ("record_id", "tx_hash", "tamper_test_ms", "detail_other_account")]
    n = len(rows)
    summary = {"n": n, "attempts": {c: {"ok": sum(r.get(c, 0) for r in rows), "of": n} for c in attempt_cols},
               "contract_entry_count_after": entry_count, "expected_entry_count": n,
               "tamper_test_ms": {"mean": round(statistics.fmean(r["tamper_test_ms"] for r in rows), 2),
                                  "max": max(r["tamper_test_ms"] for r in rows)},
               "chain_block_number_after": w3.eth.block_number,
               "meta": {"started_utc": started, "host": socket.gethostname(), "ganache_url": config.GANACHE_URL,
                        "chain_key": audit._chain_key(w3), "contract_address": contract.address,
                        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}}
    (out / "summary.json").write_text(json.dumps(summary, indent=2))

    lines = ["# Experiment 4, method 2: modification attempts (second Ganache chain)", "",
             f"Records: {n}. Entries on the contract afterwards: {entry_count} (expected {n}).", "",
             "| Attempt | Behaved as expected |", "|---|---|"]
    for c, v in summary["attempts"].items():
        lines.append(f"| {c} | {v['ok']} of {v['of']} |")
    lines += ["", f"tamper_test time per record: mean {summary['tamper_test_ms']['mean']} ms, max {summary['tamper_test_ms']['max']} ms."]
    (out / "report.md").write_text("\n".join(lines) + "\n")
    print("\n" + "\n".join(lines))
    print(f"\nWrote {out}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="exp4_tamper")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--n", type=int, default=100, help="synthetic deletion events to attack")
    r.set_defaults(func=cmd_run)
    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
