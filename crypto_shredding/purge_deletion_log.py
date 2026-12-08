"""retention limit for deletion_log"""

from __future__ import annotations

import argparse
import os

from . import audit, config

DEFAULT_RETENTION_DAYS = int(os.environ.get("CS_DELETION_LOG_RETENTION_DAYS", "365"))

_SELECT_ELIGIBLE = (
    "SELECT record_id::text, dek_id::text, deleted_at, audit_tx_hash, audit_event_hash, audit_block "
    "FROM deletion_log WHERE audit_status = 'recorded' AND deleted_at < now() - %s::interval"
)


def purge_older_than(days: int = DEFAULT_RETENTION_DAYS, *, conn=None, dry_run: bool = True) -> dict:
    """Archive and then delete deletion_log older than blockchain audit record confirm"""
    own = conn is None
    conn = conn or config.pg_connect()
    try:
        with conn.cursor() as cur:
            cur.execute(_SELECT_ELIGIBLE, (f"{days} days",))
            rows = cur.fetchall()
            eligible = len(rows)

            cur.execute(
                "SELECT count(*) FROM deletion_log "
                "WHERE audit_status = 'pending' AND deleted_at < now() - %s::interval",
                (f"{days} days",),
            )
            withheld_pending = cur.fetchone()[0]

            archived = deleted = 0
            if not dry_run and rows:
                for record_id, dek_id, deleted_at, tx_hash, event_hash, block in rows:
                    record_key = audit.compute_record_key(record_id)
                    cur.execute(
                        "INSERT INTO deletion_log_archive "
                        "(record_key, dek_id, deleted_at, audit_tx_hash, audit_event_hash, audit_block) "
                        "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (record_key) DO NOTHING",
                        (record_key, dek_id, deleted_at, tx_hash, event_hash, block),
                    )
                    archived += cur.rowcount
                cur.execute(
                    "DELETE FROM deletion_log WHERE record_id = ANY(%s::uuid[])",
                    ([r[0] for r in rows],),
                )
                deleted = cur.rowcount
                conn.commit()
    finally:
        if own:
            conn.close()
    return {
        "retention_days": days,
        "eligible_for_purge": eligible,
        "withheld_pending_audit": withheld_pending,
        "archived": archived,
        "deleted": deleted,
        "dry_run": dry_run,
    }


def verify_after_purge(record_id: str, *, conn=None) -> dict:
    """Re-verify a deletion's on-chain hash after its deletion_log has been purged"""
    record_key = audit.compute_record_key(record_id)
    own = conn is None
    conn = conn or config.pg_connect(read_only=True)
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT dek_id::text, deleted_at, audit_tx_hash FROM deletion_log_archive "
                "WHERE record_key = %s",
                (record_key,),
            )
            row = cur.fetchone()
    finally:
        if own:
            conn.close()
    if row is None:
        return {"found": False, "reason": "no archived entry for this record_id "
                                           "(not yet purged, never existed, or record_id is wrong)"}
    dek_id, deleted_at, tx_hash = row
    if not tx_hash:
        return {"found": True, "verifiable": False,
                "reason": "archived, but no blockchain transaction hash was recorded"}
    result = audit.verify_deletion_hash(record_id, dek_id, deleted_at, tx_hash)
    return {"found": True, "verifiable": True, **result}


def main() -> None:
    p = argparse.ArgumentParser(description="Purge deletion_log rows past the retention period "
                                             "(archiving dek_id/deleted_at first so verification "
                                             "keeps working), or re-verify an already-purged record.")
    p.add_argument("--days", type=int, default=DEFAULT_RETENTION_DAYS)
    p.add_argument("--apply", action="store_true", help="actually archive+delete (default is a dry run)")
    p.add_argument("--verify", metavar="RECORD_ID", help="re-verify one purged record instead of purging")
    args = p.parse_args()

    if args.verify:
        res = verify_after_purge(args.verify)
        print(res)
        return

    res = purge_older_than(args.days, dry_run=not args.apply)
    print(f"Retention period:            {res['retention_days']} days")
    print(f"Eligible for purge (recorded on-chain): {res['eligible_for_purge']}")
    print(f"Withheld (audit still pending):         {res['withheld_pending_audit']}   <- never purged")
    if res["dry_run"]:
        print(f"Dry run -- nothing archived or deleted. Re-run with --apply to purge "
              f"{res['eligible_for_purge']} row(s).")
    else:
        print(f"Archived: {res['archived']} row(s) -> deletion_log_archive.")
        print(f"Deleted:  {res['deleted']} row(s) <- deletion_log.")


if __name__ == "__main__":
    main()
