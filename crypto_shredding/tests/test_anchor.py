"""
tests for public anchoring (anchor.py)
"""

from __future__ import annotations

import os
import uuid

import pytest

from crypto_shredding import anchor, audit, config
from crypto_shredding.exceptions import AnchorError

PUBLIC_RPC = os.environ.get("CS_TEST_PUBLIC_RPC", "http://127.0.0.1:8546")

OWNER_KEY = "0x4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
OTHER_KEY = "0x6cbed15c793ce57650b9877cf6fa156fbef513c4e6134f022a85b1ffdd59b2a1"


# ---------------------------------------------------------------------------
# Pure Merkle tests
# ---------------------------------------------------------------------------
def _leaves(n):
    return [anchor.leaf_hash(os.urandom(32), os.urandom(32)) for _ in range(n)]


@pytest.mark.parametrize("n", range(1, 10))
def test_every_leaf_has_a_valid_proof(n):
    leaves = _leaves(n)
    root = anchor.merkle_root(leaves)
    for i, leaf in enumerate(leaves):
        assert anchor.verify_proof(leaf, anchor.merkle_proof(leaves, i), root)


def test_altered_leaf_or_order_changes_root():
    leaves = _leaves(5)
    root = anchor.merkle_root(leaves)
    assert anchor.merkle_root(leaves[::-1]) != root
    forged = list(leaves)
    forged[2] = anchor.leaf_hash(os.urandom(32), os.urandom(32))
    assert anchor.merkle_root(forged) != root
    assert not anchor.verify_proof(forged[2], anchor.merkle_proof(leaves, 2), root)


def test_empty_root_is_zero():
    assert anchor.merkle_root([]) == anchor.ZERO32


### Integration: local Ganache + stand-in public chain
def _reachable(url):
    from web3 import Web3
    try:
        return Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 3})).is_connected()
    except Exception:
        return False


@pytest.fixture()
def chains(tmp_path, monkeypatch):
    if not (_reachable(config.GANACHE_URL) and _reachable(PUBLIC_RPC)):
        pytest.skip("needs local Ganache on 8545 and stand-in public Ganache on 8546")
    for name in ("STATE_DIR",):
        monkeypatch.setattr(config, name, tmp_path)
    monkeypatch.setattr(config, "AUDIT_DEPLOYMENT_FILE", tmp_path / "audit_contract.json")
    monkeypatch.setattr(config, "ANCHOR_DEPLOYMENT_FILE", tmp_path / "anchor_contract.json")
    monkeypatch.setattr(config, "ANCHOR_RECEIPTS_FILE", tmp_path / "anchor_receipts.jsonl")
    monkeypatch.setattr(config, "ANCHOR_RPC_URL", PUBLIC_RPC)
    monkeypatch.setattr(config, "ANCHOR_CHAIN_ID", 11155111)
    monkeypatch.setattr(config, "ANCHOR_CONTRACT_ADDRESS", None)
    monkeypatch.setenv("CS_ANCHOR_PRIVATE_KEY", OWNER_KEY)
    audit._w3 = None
    anchor._public_w3 = None
    yield
    audit._w3 = None
    anchor._public_w3 = None


def _delete_some(n):
    out = []
    for _ in range(n):
        rid, did = str(uuid.uuid4()), str(uuid.uuid4())
        w = audit.write_deletion_hash(rid, did, "2026-10-01T12:00:00.000000+00:00")
        out.append((rid, did, w))
    return out


def test_anchor_lifecycle(chains):
    first = _delete_some(3)
    info = anchor.deploy()
    assert info["local_audit_contract"] == audit.get_contract(deploy_if_missing=False).address

    a0 = anchor.create_anchor()
    assert a0["status"] == "anchored" and a0["anchor_id"] == 0 and a0["event_count"] >= 3

    v = anchor.verify_anchor(0)
    assert v["match"], v

    p = anchor.prove_record(first[1][0])
    assert p["anchored"] and p["anchor_id"] == 0

    assert anchor.create_anchor()["status"] == "nothing_to_anchor"

    later = _delete_some(2)
    assert anchor.prove_record(later[0][0])["anchored"] is False      # not anchored yet
    a1 = anchor.create_anchor()
    assert a1["anchor_id"] == 1 and a1["from_block"] == a0["to_block"] + 1
    assert all(r["match"] for r in anchor.verify_all())
    assert anchor.prove_record(later[0][0])["anchored"]

    st = anchor.status()
    assert st["anchor_count"] == 2 and st["unanchored_deletions"] == 0


def test_rewritten_local_history_is_detected(chains):
    w3 = audit.get_web3()
    _delete_some(1)
    anchor.deploy()
    snap = w3.provider.make_request("evm_snapshot", [])["result"]
    _delete_some(2)
    a = anchor.create_anchor()
    assert anchor.verify_anchor(a["anchor_id"])["match"]

    # Operator rewrites history: roll the local chain back and record different events
    w3.provider.make_request("evm_revert", [snap])
    _delete_some(2)
    while w3.eth.block_number < a["to_block"]:
        _delete_some(1)
    v = anchor.verify_anchor(a["anchor_id"])
    assert v["match"] is False
    assert not v["checks"]["local_block_hash"]  # the rewritten chain has a different block hash


def test_public_contract_rejects_non_owner_and_gaps(chains, monkeypatch):
    _delete_some(1)
    anchor.deploy()
    c = anchor.anchor_contract()
    w3 = c.w3
    from eth_account import Account

    other = Account.from_key(OTHER_KEY)
    with pytest.raises(Exception):
        anchor._send(w3, other, c.functions.anchor(b"\x01" * 32, b"\x02" * 32, 0, 5, 1))
    owner = Account.from_key(OWNER_KEY)
    with pytest.raises(Exception):  # first anchor must start at block 0
        anchor._send(w3, owner, c.functions.anchor(b"\x01" * 32, b"\x02" * 32, 3, 5, 1))


def test_refuses_unexpected_public_chain(chains, monkeypatch):
    monkeypatch.setattr(config, "ANCHOR_CHAIN_ID", 1)  # pretend we expect mainnet
    anchor._public_w3 = None
    with pytest.raises(AnchorError, match="Refusing"):
        anchor.public_web3()


def test_key_is_read_from_ssm_securestring(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    monkeypatch.delenv("CS_ANCHOR_PRIVATE_KEY", raising=False)
    monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with moto.mock_aws():
        config.reset_clients()
        boto3.client("ssm", region_name=config.REGION).put_parameter(
            Name=config.ANCHOR_KEY_PARAM, Value=OWNER_KEY, Type="SecureString")
        acct = anchor._signing_account()
        assert acct.address.lower() == "0x90f8bf6a479f320ead074411a4b0e7944ea8c9c1"
    config.reset_clients()
