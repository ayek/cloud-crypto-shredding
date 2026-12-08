"""Interactive demo menu"""

from __future__ import annotations

import sys
import textwrap

from . import anchor, audit, config, decryption, deletion, encryption
from .exceptions import (
    AnchorError,
    AuditUnavailableError,
    CryptoShreddingError,
    RecordNotFoundError,
    RecordShreddedError,
)

WIDTH = 72
MENU = """
  1. Insert a new record
  2. View a record (decrypt)
  3. Delete a record (crypto-shred)
  4. Verify a record is irrecoverable (attempt decrypt, expect failure)
  5. Show blockchain audit entry for a deletion
  6. Exit
"""


### Output helpers
def banner(title: str) -> None:
    print("\n" + "=" * WIDTH)
    print(f" {title}")
    print("=" * WIDTH)


def step(n, text: str) -> None:
    print(f"  [{n}] {text}")


def field(label: str, value) -> None:
    print(f"      {label:<22} {value}")


def short(value: str, n: int = 8) -> str:
    return f"{value[:n]}..." if value and len(value) > n else str(value)


def hex_preview(data: bytes, n: int = 16) -> str:
    return f"{data[:n].hex()}...  ({len(data)} bytes)"

def ask(prompt: str) -> str:
    try:
        return input(f"  {prompt}").strip()
    except EOFError:
        return ""

def choose_record_id(purpose: str) -> str | None:
    """Prompt for a record_id"""
    rid = ask(f"record_id to {purpose} (Enter = list recent records): ")
    if rid:
        return rid
    live = decryption.list_recent_records(10)
    gone = deletion.list_deletion_events(5)
    rows = [(r["record_id"], "live (encrypted)") for r in live] + \
           [(g["record_id"], f"SHREDDED {g['deleted_at'][:19]}") for g in gone]
    if not rows:
        print("  No records yet.")
        return None
    print(f"\n      {'#':<3} {'record_id':<38} {'status'}")
    for i, (r, state) in enumerate(rows, 1):
        print(f"      {i:<3} {r:<38} {state}")
    pick = ask("Pick # or paste a record_id: ")
    if pick.isdigit() and 1 <= int(pick) <= len(rows):
        return rows[int(pick) - 1][0]
    return pick or None


### Menu actions
def action_insert() -> None:
    banner("INSERT A NEW RECORD  (envelope encryption)")
    print("  Enter the record's details, or press Enter on 'Full name' to use")
    print("  a synthetic (Faker) record.\n")
    name = ask("Full name: ")
    if name:
        record = {
            "full_name": name,
            "email": ask("Email: "),
            "date_of_birth": ask("Date of birth (YYYY-MM-DD): "),
            "address": ask("Address: "),
        }
    else:
        try:
            from faker import Faker
        except ImportError:
            print("  Faker is not installed")
            return
        fake = Faker()
        record = {
            "full_name": fake.name(),
            "email": fake.email(),
            "date_of_birth": fake.date_of_birth(minimum_age=18, maximum_age=90).isoformat(),
            "address": fake.address().replace("\n", ", "),
        }
        print("  Synthetic record generated:")
        for k in encryption.PII_FIELDS:
            field(k, record[k])
    print()

    result = encryption.encrypt_and_insert_record(record)
    row = decryption.fetch_encrypted_row(result["record_id"])

    step(1, f"KMS GenerateDataKey under {config.KMS_KEY_ALIAS}: fresh 256-bit DEK issued.")
    step(2, "Each PII field encrypted with AES-256-GCM using that DEK.")
    step(3, "Plaintext DEK wiped from memory (never logged, returned or stored).")
    step(4, "Ciphertext row inserted into PostgreSQL (personal_records):")
    field("record_id", row["record_id"])
    field("full_name ", hex_preview(row["full_name"]))
    field("email ", hex_preview(row["email"]))
    field("encryption_nonce", row["encryption_nonce"].hex())
    step(5, f"Wrapped DEK stored separately in DynamoDB ({config.DEK_TABLE_NAME}):")
    field("dek_id", result["dek_id"])
    print(f"\n  Record {short(result['record_id'])} encrypted and inserted. "
          f"DEK stored as dek_id {short(result['dek_id'])}.")


def action_view() -> None:
    banner("VIEW A RECORD  (decrypt)")
    rid = choose_record_id("view")
    if not rid:
        return
    try:
        row = decryption.fetch_encrypted_row(rid)
    except RecordNotFoundError:
        log = deletion.get_deletion_log(rid)
        if log is None:
            raise
        print(f"\n  This record was crypto-shredded at {log['deleted_at']}.")
        return
    step(1, "Encrypted row fetched from PostgreSQL:")
    field("full_name ", hex_preview(row["full_name"]))
    field("dek_id", row["dek_id"])
    record = decryption.decrypt_encrypted_row(row)
    step(2, "Wrapped DEK found in DynamoDB.")
    step(3, "KMS Decrypt unwrapped the DEK.")
    step(4, "Plaintext DEK wiped from memory.")
    print("\n  Decrypted record:")
    for k in ("record_id", *encryption.PII_FIELDS, "consent_status", "created_at"):
        field(k, record[k])


def action_delete() -> None:
    banner("DELETE A RECORD  (crypto-shred + remove)")
    rid = choose_record_id("crypto-shred")
    if not rid:
        return
    try:
        row = decryption.fetch_encrypted_row(rid)
    except RecordNotFoundError:
        log = deletion.get_deletion_log(rid)
        if log:
            print(f"\n  Record {short(log['record_id'])} was already crypto-shredded at "
                  f"{log['deleted_at']}.")
            return
        raise
    print()
    field("record_id", row["record_id"])
    field("dek_id", row["dek_id"])
    field("full_name ", hex_preview(row["full_name"]))
    if ask("Permanently erase this record? Type 'yes' to confirm: ").lower() != "yes":
        print("  Cancelled.")
        return
    print()

    result = deletion.crypto_shred(row["record_id"])
    step(1, "dek_id looked up in PostgreSQL.")
    step(2, f"Wrapped DEK {short(result['dek_id'])} deleted from DynamoDB.")
    step(3, "Confirms the DEK is gone:")
    print("        every copy of this record's ciphertext (live table, snapshots, WAL) is now unreadable.")
    step(4, "PostgreSQL transaction: deletion logged + live row deleted.")
    field("deletion_log entry", f"record_id, dek_id, deleted_at={result['deleted_at']}")
    field("live row deleted", "yes" if result["row_deleted"] else "no (already gone)")
    if result["status"] == "completed":
        print("      (the key had been destroyed by an earlier)")
    if result["audit"]:
        a = result["audit"]
        step(5, "Deletion event hashed and written to the blockchain audit trail:")
        field("event_hash (SHA-256)", a["event_hash"])
        field("tx_hash", a["tx_hash"])
        field("block", a["block_number"])
    else:
        step(5, "WARNING: blockchain write failed.")
        field("reason", result["audit_error"])
    print(f"\n  Record {short(result['record_id'])} erased at {result['deleted_at']}.")


def action_verify_irrecoverable() -> None:
    banner("VERIFY A RECORD IS IRRECOVERABLE")
    rid = choose_record_id("check")
    if not rid:
        return
    try:
        row = decryption.fetch_encrypted_row(rid)
    except RecordNotFoundError:
        log = deletion.get_deletion_log(rid)
        if log is None:
            raise
        step(1, "Live row: not in personal_records.")
        field("deletion_log", f"deleted_at {log['deleted_at']}, audit {log['audit_status']}")
        present = decryption.dek_exists(log["dek_id"])
        step(2, f"Wrapped DEK {short(log['dek_id'])} in DynamoDB: {'PRESENT (unexpected!)' if present else 'absent'}")
        step(3, "Attempting decryption through the application ...")
        try:
            decryption.decrypt_record(rid)
        except RecordShreddedError:
            print("\n  RESULT: IRRECOVERABLE.")
        return
    step(1, "Live row present in PostgreSQL (encrypted):")
    field("full_name ", hex_preview(row["full_name"]))
    field("dek_id", row["dek_id"])
    step(2, "Attempting full decryption ...")
    try:
        decryption.decrypt_encrypted_row(row)
    except RecordShreddedError as exc:
        step(3, f"Wrapped DEK {short(exc.dek_id)} is absent from DynamoDB.")
        print("\n  RESULT: IRRECOVERABLE (key destroyed)")
        return
    print("\n  RESULT: record DECRYPTED SUCCESSFULLY.")


def action_audit() -> None:
    banner("BLOCKCHAIN AUDIT ENTRY FOR A DELETION")
    rid = choose_record_id("look up")
    if not rid:
        return
    entry = audit.find_deletion_entry(rid)
    if entry is None:
        print(f"  No deletion recorded on-chain for record {rid}.")
        return
    dek_id = deletion.lookup_dek_id(str(rid))  # from deletion_log once the row is gone
    step(1, "Entry found in the DeletionAuditLog contract:")
    field("tx_hash", entry["tx_hash"])
    field("block", entry["block_number"])
    field("deleted_at", entry["deleted_at"])
    field("on-chain hash", entry["event_hash"])
    step(2, "Independent re-computation: SHA-256(record_id|dek_id|deleted_at)")
    field("dek_id (deletion_log)", dek_id)
    v = audit.verify_deletion_hash(rid, dek_id, entry["deleted_at"], entry["tx_hash"])
    field("recomputed hash", v["recomputed_hash"])
    print()
    if v["match"]:
        print("  VERIFIED: the on-chain record matches this deletion event exactly.")
    else:
        print(f"  MISMATCH: {v['reason']}")

    if anchor.is_configured():
        step(3, "Public anchor (independent of the local chain operator):")
        p = anchor.prove_record(rid)
        if p["anchored"]:
            field("anchor #", p["anchor_id"])
            field("public Merkle root", p["public_merkle_root"])
            field("Merkle proof steps", len(p["proof"]))
            field("public record", p["explorer_url"])
            print("\n  ANCHORED: this deletion is included in a commitment stored on the public network.")
        else:
            print(f"      not anchored: {p['reason']}")


def action_anchor() -> None:
    banner("A. ANCHOR THE AUDIT TRAIL TO THE PUBLIC NETWORK")
    st = anchor.status()
    field("public chain id", st["public_chain_id"])
    field("anchor contract", st["anchor_contract"])
    field("anchors so far", st["anchor_count"])
    field("unanchored deletions", st["unanchored_deletions"])
    if st["unanchored_deletions"] == 0:
        print("\n  Nothing new to anchor.")
    elif ask("Write a new public anchor now? Type 'yes': ").lower() == "yes":
        print("  Sending transaction to the public network (can take up to a minute)...")
        r = anchor.create_anchor()
        step(1, f"Merkle root of {r['event_count']} deletion event(s) in local blocks "
                f"{r['from_block']}-{r['to_block']}: {r['merkle_root']}")
        step(2, f"Local block hash committed: {r['local_block_hash']}")
        step(3, f"Public anchor #{r['anchor_id']} written: {r['explorer_url']}")
    print("\n  Verifying every anchor against the local chain:")
    for v in anchor.verify_all():
        field(f"anchor #{v['anchor_id']}", "MATCH" if v["match"] else f"MISMATCH ({v['reason']})")


ACTIONS = {
    "1": action_insert,
    "2": action_view,
    "3": action_delete,
    "4": action_verify_irrecoverable,
    "5": action_audit,
    "a": action_anchor,
}


def main() -> None:
    banner("CRYPTO-SHREDDING DEMO")
    print(f"  KMS CMK: {config.KMS_KEY_ALIAS}   DynamoDB: {config.DEK_TABLE_NAME}")
    print(f"  PostgreSQL: personal_records     Ganache: {config.GANACHE_URL}")
    while True:
        print(MENU.rstrip("\n") + ("\n  A. Anchor audit trail to the public network\n" if anchor.is_configured() else "\n"))
        choice = ask("Choose an option (1-6" + (", A" if anchor.is_configured() else "") + "): ")
        if choice in ("6", "q", "exit", ""):
            if choice == "" and sys.stdin.isatty():
                continue
            print("  Goodbye.")
            return
        action = ACTIONS.get(choice.lower())
        if action is None:
            print("  Please enter a number from 1 to 6" + (" or A." if anchor.is_configured() else "."))
            continue
        try:
            action()
        except RecordNotFoundError as exc:
            print(f"\n  Not found: {exc}")
        except RecordShreddedError as exc:
            print(f"\n  This record is crypto-shredded and cannot be decrypted.\n  ({exc})")
        except AnchorError as exc:
            print(f"\n  Public anchoring unavailable: {exc}")
        except AuditUnavailableError as exc:
            print(f"\n  Blockchain audit trail unavailable: {exc}")
        except CryptoShreddingError as exc:
            print(f"\n  {type(exc).__name__}: {exc}")
        except ValueError as exc:
            print(f"\n  Invalid input: {exc}")
        except KeyboardInterrupt:
            print("\n  Cancelled.")
        except Exception as exc:  # last resort: never show a traceback live
            msg = textwrap.shorten(str(exc), 300)
            print(f"\n  Unexpected error ({type(exc).__name__}): {msg}")
            print("  Check AWS credentials, the database connection and Ganache.")


if __name__ == "__main__":
    main()
