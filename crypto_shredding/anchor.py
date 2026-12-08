"""public anchoring of the local blockchain audit trail"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

from . import audit, config
from .exceptions import AnchorError, AuditUnavailableError

ZERO32 = b"\x00" * 32
_LEAF_PREFIX, _NODE_PREFIX = b"\x00", b"\x01"

### Merkle tree
def _b32(value) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        b = bytes(value)
    else:
        text = str(value)
        b = bytes.fromhex(text[2:] if text.startswith("0x") else text)
    if len(b) != 32:
        raise ValueError("expected 32 bytes")
    return b


def leaf_hash(record_key, event_hash) -> bytes:
    return hashlib.sha256(_LEAF_PREFIX + _b32(record_key) + _b32(event_hash)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(_NODE_PREFIX + left + right).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return ZERO32
    level = list(leaves)
    while len(level) > 1:
        nxt = [_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])  # odd node carried up unchanged
        level = nxt
    return level[0]


def merkle_proof(leaves: list[bytes], index: int) -> list[tuple[str, bytes]]:
    """Siblings from leaf to root"""
    proof, level, idx = [], list(leaves), index
    while len(level) > 1:
        sibling = idx ^ 1
        if sibling < len(level):
            proof.append(("L" if sibling < idx else "R", level[sibling]))
        nxt = [_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level, idx = nxt, idx // 2
    return proof


def verify_proof(leaf: bytes, proof: list[tuple[str, bytes]], root: bytes) -> bool:
    h = leaf
    for side, sibling in proof:
        h = _node(sibling, h) if side == "L" else _node(h, sibling)
    return h == root


### Connections
def _hex(b) -> str:
    return audit._hex(b)


def is_configured() -> bool:
    return bool(config.ANCHOR_RPC_URL)


_public_w3 = None


def public_web3():
    """Web3 for the public network, with a chain-id safety check."""
    global _public_w3
    from web3 import Web3

    if not config.ANCHOR_RPC_URL:
        raise AnchorError("Public anchoring is not configured: set CS_ANCHOR_RPC_URL.")
    if _public_w3 is None or not _public_w3.is_connected():
        w3 = Web3(Web3.HTTPProvider(config.ANCHOR_RPC_URL, request_kwargs={"timeout": 30}))
        if not w3.is_connected():
            raise AnchorError("Cannot reach the public network RPC endpoint (CS_ANCHOR_RPC_URL).")
        chain_id = w3.eth.chain_id
        if chain_id != config.ANCHOR_CHAIN_ID:
            raise AnchorError(
                f"Public RPC is chain id {chain_id}, but CS_ANCHOR_CHAIN_ID is "
                f"{config.ANCHOR_CHAIN_ID}. Refusing to send transactions to an unexpected network."
            )
        _public_w3 = w3
    return _public_w3


def _signing_account():
    """Load the anchoring key from SSM Parameter Store (SecureString)."""
    from eth_account import Account

    key = os.environ.get("CS_ANCHOR_PRIVATE_KEY")
    if not key:
        try:
            key = config.ssm_client().get_parameter(
                Name=config.ANCHOR_KEY_PARAM, WithDecryption=True
            )["Parameter"]["Value"].strip()
        except Exception as exc:
            raise AnchorError(
                f"Could not read the anchoring key from SSM parameter {config.ANCHOR_KEY_PARAM} "
                f"({type(exc).__name__})."
            ) from None
    try:
        return Account.from_key(key)
    except Exception:
        raise AnchorError("The anchoring key is not a valid Ethereum private key.") from None
    finally:
        del key


def _load_artifact() -> dict:
    with config.ANCHOR_ARTIFACT.open(encoding="utf-8") as f:
        return json.load(f)


def _saved_deployment() -> dict:
    try:
        with config.ANCHOR_DEPLOYMENT_FILE.open(encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def anchor_contract():
    w3 = public_web3()
    address = config.ANCHOR_CONTRACT_ADDRESS or _saved_deployment().get("address")
    if not address:
        raise AnchorError("No AuditAnchor contract")
    address = w3.to_checksum_address(address)
    if w3.eth.get_code(address) in (b"", None):
        raise AnchorError(f"No contract code at {address} on the public network.")
    return w3.eth.contract(address=address, abi=_load_artifact()["abi"])


def _send(w3, account, fn_or_tx) -> dict:
    """Build, sign and send a transaction"""
    tx = fn_or_tx.build_transaction({
        "from": account.address,
        "nonce": w3.eth.get_transaction_count(account.address, "pending"),
        "chainId": w3.eth.chain_id,
    })
    signed = account.sign_transaction(tx)
    raw = getattr(signed, "raw_transaction", None) or getattr(signed, "rawTransaction")
    tx_hash = w3.eth.send_raw_transaction(raw)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=config.ANCHOR_TX_TIMEOUT)
    if receipt["status"] != 1:
        raise AnchorError(f"Public transaction {_hex(tx_hash)} reverted.")
    return receipt


def explorer_tx_url(tx_hash: str) -> str:
    return f"{config.ANCHOR_EXPLORER_URL.rstrip('/')}/tx/{tx_hash}"


def explorer_address_url(address: str) -> str:
    return f"{config.ANCHOR_EXPLORER_URL.rstrip('/')}/address/{address}"


### Local chain data
def local_events(from_block: int, to_block: int) -> list[dict]:
    """DeletionRecorded events chain order"""
    contract = audit.get_contract(deploy_if_missing=False)
    logs = contract.events.DeletionRecorded.get_logs(from_block=from_block, to_block=to_block)
    logs = sorted(logs, key=lambda l: (l["blockNumber"], l["logIndex"]))
    return [{
        "block_number": l["blockNumber"],
        "log_index": l["logIndex"],
        "tx_hash": _hex(l["transactionHash"]),
        "record_key": _hex(l["args"]["recordKey"]),
        "event_hash": _hex(l["args"]["eventHash"]),
        "deleted_at": l["args"]["deletedAt"],
    } for l in logs]


def commitment(from_block: int, to_block: int) -> dict:
    """Recompute an anchor"""
    local = audit.get_contract(deploy_if_missing=False)
    events = local_events(from_block, to_block)
    leaves = [leaf_hash(e["record_key"], e["event_hash"]) for e in events]
    block = local.w3.eth.get_block(to_block)
    return {
        "merkle_root": _hex(merkle_root(leaves)),
        "local_block_hash": _hex(block["hash"]),
        "from_block": from_block,
        "to_block": to_block,
        "event_count": len(events),
        "events": events,
    }


def _anchor_tuple_to_dict(anchor_id: int, a) -> dict:
    return {
        "anchor_id": anchor_id,
        "merkle_root": _hex(a[0]),
        "local_block_hash": _hex(a[1]),
        "from_block": a[2],
        "to_block": a[3],
        "event_count": a[4],
        "anchored_at": datetime.fromtimestamp(a[5], tz=timezone.utc).isoformat(),
    }


def list_anchors() -> list[dict]:
    c = anchor_contract()
    receipts = _receipts_by_id()
    out = []
    for i in range(c.functions.anchorCount().call()):
        d = _anchor_tuple_to_dict(i, c.functions.getAnchor(i).call())
        tx = receipts.get(i)
        d["public_tx_hash"] = tx
        d["explorer_url"] = explorer_tx_url(tx) if tx else explorer_address_url(c.address)
        out.append(d)
    return out


def _receipts_by_id() -> dict:
    out = {}
    try:
        with config.ANCHOR_RECEIPTS_FILE.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    r = json.loads(line)
                    out[r["anchor_id"]] = r["public_tx_hash"]
    except FileNotFoundError:
        pass
    return out


### Public API
def deploy() -> dict:
    """Deploy AuditAnchor on the public network, DeletionAuditLog contract and local chain id. """
    local = audit.get_contract(deploy_if_missing=True)
    w3 = public_web3()
    account = _signing_account()
    art = _load_artifact()
    factory = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
    receipt = _send(w3, account, factory.constructor(local.address, local.w3.eth.chain_id))
    info = {
        "address": receipt["contractAddress"],
        "public_chain_id": w3.eth.chain_id,
        "deploy_block": receipt["blockNumber"],
        "deploy_tx_hash": _hex(receipt["transactionHash"]),
        "local_audit_contract": local.address,
        "local_chain_id": local.w3.eth.chain_id,
        "owner": account.address,
    }
    config.STATE_DIR.mkdir(parents=True, exist_ok=True)
    with config.ANCHOR_DEPLOYMENT_FILE.open("w", encoding="utf-8") as f:
        json.dump(info, f, indent=2)
    info["explorer_url"] = explorer_address_url(info["address"])
    return info


def _check_binding(c, local) -> None:
    bound_contract = c.functions.localAuditContract().call()
    bound_chain = c.functions.localChainId().call()
    if bound_contract.lower() != local.address.lower() or bound_chain != local.w3.eth.chain_id:
        raise AnchorError(
            "The public AuditAnchor contract is bound to a different local audit chain "
            f"(contract {bound_contract}, chain {bound_chain})."
        )

def create_anchor(force: bool = False) -> dict:
    """Anchor all local blocks not yet anchored and returns the anchor details"""
    c = anchor_contract()
    local = audit.get_contract(deploy_if_missing=False)
    _check_binding(c, local)

    count = c.functions.anchorCount().call()
    from_block = 0 if count == 0 else c.functions.getAnchor(count - 1).call()[3] + 1
    to_block = local.w3.eth.block_number
    if to_block < from_block:
        return {"status": "nothing_to_anchor", "reason": "no new local blocks"}

    com = commitment(from_block, to_block)
    if com["event_count"] == 0 and not force:
        return {"status": "nothing_to_anchor", "reason": "no new deletion events",
                "from_block": from_block, "to_block": to_block}

    w3 = c.w3
    account = _signing_account()
    receipt = _send(w3, account, c.functions.anchor(
        com["merkle_root"], com["local_block_hash"], from_block, to_block, com["event_count"]))
    logs = c.events.Anchored().process_receipt(receipt)
    anchor_id = logs[0]["args"]["anchorId"] if logs else count
    tx_hash = _hex(receipt["transactionHash"])

    record = {"anchor_id": anchor_id, "public_tx_hash": tx_hash, "public_block": receipt["blockNumber"],
              "from_block": from_block, "to_block": to_block, "event_count": com["event_count"],
              "merkle_root": com["merkle_root"], "local_block_hash": com["local_block_hash"],
              "created_at": datetime.now(timezone.utc).isoformat()}
    config.STATE_DIR.mkdir(parents=True, exist_ok=True)
    with config.ANCHOR_RECEIPTS_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    return {"status": "anchored", **record, "explorer_url": explorer_tx_url(tx_hash)}


def verify_anchor(anchor_id: int) -> dict:
    """Recompute anchor from the local chain and compare it with the public copy."""
    c = anchor_contract()
    pub = _anchor_tuple_to_dict(anchor_id, c.functions.getAnchor(anchor_id).call())
    result = {"anchor_id": anchor_id, "public": pub, "match": False, "reason": None}
    try:
        local = audit.get_contract(deploy_if_missing=False)
        _check_binding(c, local)
        if local.w3.eth.block_number < pub["to_block"]:
            result["reason"] = "local chain is shorter than the anchored range"
            return result
        com = commitment(pub["from_block"], pub["to_block"])
    except (AnchorError, AuditUnavailableError) as exc:
        result["reason"] = str(exc)
        return result

    checks = {
        "merkle_root": com["merkle_root"] == pub["merkle_root"],
        "local_block_hash": com["local_block_hash"] == pub["local_block_hash"],
        "event_count": com["event_count"] == pub["event_count"],
    }
    result.update(recomputed={k: com[k] for k in ("merkle_root", "local_block_hash", "event_count")},
                  checks=checks, match=all(checks.values()))
    if not result["match"]:
        result["reason"] = "mismatch in: " + ", ".join(k for k, v in checks.items() if not v)
    tx = _receipts_by_id().get(anchor_id)
    result["explorer_url"] = explorer_tx_url(tx) if tx else explorer_address_url(c.address)
    return result


def verify_all() -> list[dict]:
    c = anchor_contract()
    return [verify_anchor(i) for i in range(c.functions.anchorCount().call())]


def prove_record(record_id: str) -> dict:
    """proof that the deletion of `record_id` is covered by a public anchor"""
    entry = audit.find_deletion_entry(record_id)
    if entry is None:
        return {"anchored": False, "reason": "no deletion recorded on the local chain for this record"}
    c = anchor_contract()
    block = entry["block_number"]
    for i in range(c.functions.anchorCount().call()):
        pub = _anchor_tuple_to_dict(i, c.functions.getAnchor(i).call())
        if pub["from_block"] <= block <= pub["to_block"]:
            events = local_events(pub["from_block"], pub["to_block"])
            leaves = [leaf_hash(e["record_key"], e["event_hash"]) for e in events]
            idx = next((k for k, e in enumerate(events) if e["tx_hash"] == entry["tx_hash"]), None)
            if idx is None:
                return {"anchored": False, "anchor_id": i,
                        "reason": "event missing from the local chain range"}
            proof = merkle_proof(leaves, idx)
            ok = verify_proof(leaves[idx], proof, _b32(pub["merkle_root"]))
            tx = _receipts_by_id().get(i)
            return {
                "anchored": ok,
                "anchor_id": i,
                "leaf": _hex(leaves[idx]),
                "proof": [{"side": s, "hash": _hex(h)} for s, h in proof],
                "public_merkle_root": pub["merkle_root"],
                "anchored_at": pub["anchored_at"],
                "explorer_url": explorer_tx_url(tx) if tx else explorer_address_url(c.address),
                "reason": None if ok else "proof does not reach to the public Merkle root",
            }
    return {"anchored": False, "reason": "recorded locally but not anchored yet"}

def status() -> dict:
    c = anchor_contract()
    local = audit.get_contract(deploy_if_missing=False)
    count = c.functions.anchorCount().call()
    last_to = c.functions.getAnchor(count - 1).call()[3] if count else -1
    return {
        "public_chain_id": c.w3.eth.chain_id,
        "anchor_contract": c.address,
        "explorer_url": explorer_address_url(c.address),
        "anchor_count": count,
        "last_anchored_local_block": last_to,
        "local_block_number": local.w3.eth.block_number,
        "unanchored_deletions": len(local_events(last_to + 1, local.w3.eth.block_number))
        if local.w3.eth.block_number > last_to else 0,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Public anchoring of the local audit chain.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("deploy")
    p_create = sub.add_parser("create")
    p_create.add_argument("--force", action="store_true", help="anchor even with no new deletion events")
    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--id", type=int, help="anchor id (default: verify all)")
    p_prove = sub.add_parser("prove")
    p_prove.add_argument("record_id")
    args = parser.parse_args()

    try:
        if args.cmd == "status":
            out = status()
        elif args.cmd == "deploy":
            out = deploy()
        elif args.cmd == "create":
            out = create_anchor(force=args.force)
        elif args.cmd == "verify":
            out = verify_anchor(args.id) if args.id is not None else verify_all()
        else:
            out = prove_record(args.record_id)
    except (AnchorError, AuditUnavailableError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(out, indent=2, default=str))


if __name__ == "__main__":
    main()
