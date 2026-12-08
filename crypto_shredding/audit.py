"""Blockchain audit trail (Ganache via web3.py)"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone

from . import config
from .exceptions import AuditUnavailableError

HASH_FIELD_ORDER = ("record_id", "dek_id", "deleted_at")
HASH_SEPARATOR = "|"


### Hashing
def _canonical_uuid(value: str) -> str:
    try:
        return str(uuid.UUID(str(value).strip()))
    except ValueError:
        raise ValueError(f"'{value}' is not a valid UUID.") from None


def normalise_timestamp(deleted_at: str | datetime) -> str:
    """Canonical deleted_at: UTC, microseconds, '+00:00' suffix."""
    if isinstance(deleted_at, datetime):
        dt = deleted_at
    else:
        dt = datetime.fromisoformat(str(deleted_at).strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("deleted_at must be timezone-aware (UTC).")
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


def canonical_event_string(record_id: str, dek_id: str, deleted_at: str) -> str:
    return HASH_SEPARATOR.join(
        (_canonical_uuid(record_id), _canonical_uuid(dek_id), normalise_timestamp(deleted_at))
    )


def compute_event_hash(record_id: str, dek_id: str, deleted_at: str) -> str:
    """0x-prefixed hex SHA-256 of the canonical event string."""
    digest = hashlib.sha256(canonical_event_string(record_id, dek_id, deleted_at).encode("utf-8"))
    return "0x" + digest.hexdigest()


def compute_record_key(record_id: str) -> str:
    return "0x" + hashlib.sha256(_canonical_uuid(record_id).encode("utf-8")).hexdigest()


def _hex(value) -> str:
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    text = str(value)
    return text if text.startswith("0x") else "0x" + text

### Connection + contract
_w3 = None


def get_web3():
    global _w3
    from web3 import Web3

    if _w3 is None or not _w3.is_connected():
        w3 = Web3(Web3.HTTPProvider(config.GANACHE_URL, request_kwargs={"timeout": 10}))
        if not w3.is_connected():
            raise AuditUnavailableError(
                f"Cannot reach Ganache at {config.GANACHE_URL}. Start it with e.g. "
                f"`ganache --database.dbPath ./ganache_db` (see README)."
            )
        accounts = w3.eth.accounts
        if config.AUDIT_ACCOUNT:
            w3.eth.default_account = w3.to_checksum_address(config.AUDIT_ACCOUNT)
        elif accounts:
            w3.eth.default_account = accounts[0]
        else:
            raise AuditUnavailableError("Ganache exposes no unlocked accounts.")
        _w3 = w3
    return _w3


def _load_artifact() -> dict:
    with config.CONTRACT_ARTIFACT.open(encoding="utf-8") as f:
        return json.load(f)


def _read_deployments() -> dict:
    try:
        with config.AUDIT_DEPLOYMENT_FILE.open(encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _save_deployment(chain_key: str, address: str) -> None:
    data = _read_deployments()
    data[chain_key] = address
    config.STATE_DIR.mkdir(parents=True, exist_ok=True)
    with config.AUDIT_DEPLOYMENT_FILE.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _chain_key(w3) -> str:
    """Identifies a specific chain instance"""
    genesis = w3.eth.get_block(0)["hash"]
    return f"{w3.eth.chain_id}:{_hex(genesis)}"


def get_contract(deploy_if_missing: bool = True):
    """Return the DeletionAuditLog contract on the current chain"""
    w3 = get_web3()
    artifact = _load_artifact()

    address = config.AUDIT_CONTRACT_ADDRESS or _read_deployments().get(_chain_key(w3))
    if address and w3.eth.get_code(w3.to_checksum_address(address)) not in (b"", None):
        return w3.eth.contract(address=w3.to_checksum_address(address), abi=artifact["abi"])
    if config.AUDIT_CONTRACT_ADDRESS:
        raise AuditUnavailableError(
            f"No contract code at CS_AUDIT_CONTRACT_ADDRESS={config.AUDIT_CONTRACT_ADDRESS}."
        )
    if not deploy_if_missing:
        raise AuditUnavailableError("Audit contract does not deployed on this chain")

    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    tx_hash = factory.constructor().transact()
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)
    if receipt["status"] != 1:
        raise AuditUnavailableError("Audit contract deployment failed")
    _save_deployment(_chain_key(w3), receipt["contractAddress"])
    return w3.eth.contract(address=receipt["contractAddress"], abi=artifact["abi"])

### Write, read & verify
def write_deletion_hash(record_id: str, dek_id: str, deleted_at: str) -> dict:
    """Hash the deletion event and write it on-chain"""
    deleted_at = normalise_timestamp(deleted_at)
    event_hash = compute_event_hash(record_id, dek_id, deleted_at)
    record_key = compute_record_key(record_id)

    contract = get_contract()
    w3 = contract.w3
    tx_hash = contract.functions.recordDeletion(record_key, event_hash, deleted_at).transact()
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)
    if receipt["status"] != 1:
        raise AuditUnavailableError(
            f"Audit transaction {_hex(tx_hash)} reverted"
        )
    return {
        "tx_hash": _hex(tx_hash),
        "event_hash": event_hash,
        "record_key": record_key,
        "block_number": receipt["blockNumber"],
        "contract_address": contract.address,
        "deleted_at": deleted_at,
    }


def _decode_deletion_event(contract, receipt) -> dict | None:
    from web3.logs import DISCARD

    events = contract.events.DeletionRecorded().process_receipt(receipt, errors=DISCARD)
    events = [e for e in events if e["address"] == contract.address]
    if not events:
        return None
    args = events[0]["args"]
    return {
        "record_key": _hex(args["recordKey"]),
        "event_hash": _hex(args["eventHash"]),
        "deleted_at": args["deletedAt"],
        "recorder": args["recorder"],
        "block_timestamp": args["blockTimestamp"],
    }


def verify_deletion_hash(record_id: str, dek_id: str, deleted_at: str, tx_hash: str) -> dict:
    """Recompute the event hash and compare with the  hash recorded on-chain in transaction"""
    recomputed = compute_event_hash(record_id, dek_id, deleted_at)
    record_key = compute_record_key(record_id)
    result = {
        "match": False,
        "onchain_hash": None,
        "recomputed_hash": recomputed,
        "tx_hash": _hex(tx_hash),
        "block_number": None,
        "record_key_match": False,
        "contract_state_hash": None,
        "reason": None,
    }

    contract = get_contract(deploy_if_missing=False)
    w3 = contract.w3
    try:
        receipt = w3.eth.get_transaction_receipt(tx_hash)
    except Exception:
        result["reason"] = "transaction not found on this chain"
        return result
    result["block_number"] = receipt["blockNumber"]
    if receipt["status"] != 1:
        result["reason"] = "transaction reverted"
        return result

    event = _decode_deletion_event(contract, receipt)
    if event is None:
        result["reason"] = "no DeletionRecorded event in transaction"
        return result

    stored_hash, _, _ = contract.functions.getDeletion(record_key).call()
    result.update(
        onchain_hash=event["event_hash"],
        onchain_deleted_at=event["deleted_at"],
        record_key_match=(event["record_key"] == record_key),
        contract_state_hash=_hex(stored_hash),
    )
    result["match"] = (
        result["record_key_match"]
        and event["event_hash"] == recomputed
        and result["contract_state_hash"] == recomputed
    )
    if not result["match"]:
        result["reason"] = (
            "record_key does not belong to this record_id"
            if not result["record_key_match"]
            else "hash mismatch: event data differs from recording"
        )
    return result


def find_deletion_entry(record_id: str) -> dict | None:
    """Look up the on chain entry for record_id"""
    contract = get_contract(deploy_if_missing=False)
    record_key = compute_record_key(record_id)
    stored_hash, _, _ = contract.functions.getDeletion(record_key).call()
    if int.from_bytes(stored_hash, "big") == 0:
        return None
    logs = contract.events.DeletionRecorded.get_logs(
        from_block=0, argument_filters={"recordKey": record_key}
    )
    if not logs:
        return None
    log = logs[0]
    return {
        "tx_hash": _hex(log["transactionHash"]),
        "block_number": log["blockNumber"],
        "event_hash": _hex(log["args"]["eventHash"]),
        "deleted_at": log["args"]["deletedAt"],
        "recorder": log["args"]["recorder"],
        "block_timestamp": log["args"]["blockTimestamp"],
        "contract_state_hash": _hex(stored_hash),
    }


### Experiment 4: tamper test
def tamper_test(record_id: str, dek_id: str, deleted_at: str, tx_hash: str) -> dict:
    """Try to alter an existing audit entry and confirm every attempt"""
    from web3.exceptions import ContractLogicError

    contract = get_contract(deploy_if_missing=False)
    w3 = contract.w3
    record_key = compute_record_key(record_id)
    forged_hash = "0x" + hashlib.sha256(b"forged-" + record_key.encode()).hexdigest()
    original_tx = w3.eth.get_transaction(tx_hash)
    block_hash_before = _hex(w3.eth.get_block(original_tx["blockNumber"])["hash"])
    report = {"record_id": _canonical_uuid(record_id), "tx_hash": _hex(tx_hash)}

    # Overwrite through the contract
    attempt = {"expected": "revert"}
    try:
        forged_tx = contract.functions.recordDeletion(
            record_key, forged_hash, normalise_timestamp(datetime.now(timezone.utc))
        ).transact({"gas": 200_000})
        receipt = w3.eth.wait_for_transaction_receipt(forged_tx, timeout=30)
        attempt["passed"] = receipt["status"] == 0
        attempt["detail"] = (
            f"mined in block {receipt['blockNumber']} with status 0 (reverted); state unchanged"
            if attempt["passed"] else "UNEXPECTED: forged transaction succeeded"
        )
    except (ContractLogicError, ValueError) as exc:
        attempt["passed"] = True
        attempt["detail"] = f"node rejected transaction: {exc}"
    report["overwrite_via_contract"] = attempt

    # Replace the original transaction by reusing its nonce
    attempt = {"expected": "nonce already used"}
    try:
        w3.eth.send_transaction({
            "from": original_tx["from"],
            "to": original_tx["to"],
            "nonce": original_tx["nonce"],
            "data": contract.encode_abi("recordDeletion", args=[record_key, forged_hash, "forged"]),
            "gas": 200_000,
        })
        attempt["passed"] = False
        attempt["detail"] = "UNEXPECTED: node accepted a transaction reusing a mined nonce"
    except Exception as exc:
        attempt["passed"] = True
        attempt["detail"] = f"node rejected transaction: {exc}"
    report["replace_original_tx"] = attempt

    # Forged event must not verify
    forged_time = normalise_timestamp("2000-01-01T00:00:00+00:00")
    forged_check = verify_deletion_hash(record_id, dek_id, forged_time, tx_hash)
    report["altered_event_detected"] = {
        "expected": "mismatch",
        "passed": forged_check["match"] is False,
        "detail": f"recomputed {forged_check['recomputed_hash']} vs on-chain {forged_check['onchain_hash']}",
    }

    # Original entry intact
    genuine = verify_deletion_hash(record_id, dek_id, deleted_at, tx_hash)
    block_hash_after = _hex(w3.eth.get_block(original_tx["blockNumber"])["hash"])
    report["original_intact"] = {
        "expected": "still verifies, block hash unchanged",
        "passed": genuine["match"] and block_hash_before == block_hash_after,
        "detail": f"match={genuine['match']}, block hash {block_hash_after}",
    }

    report["tamper_rejected"] = all(
        report[k]["passed"]
        for k in ("overwrite_via_contract", "replace_original_tx", "altered_event_detected", "original_intact")
    )
    return report
