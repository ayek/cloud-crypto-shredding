"""Configuration for the crypto_shredding package"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

import boto3

# ##Resource names (must match the provisioning scripts)

REGION = os.environ.get("CS_AWS_REGION", "eu-west-1")
KMS_KEY_ALIAS = os.environ.get("CS_KMS_KEY_ALIAS", "alias/crypto-shredding-project-cmk")
DEK_TABLE_NAME = os.environ.get("CS_DEK_TABLE", "personal_records_deks")
PG_TABLE_NAME = "personal_records"

### Blockchain audit trail

GANACHE_URL = os.environ.get("CS_GANACHE_URL", "http://127.0.0.1:8545")
AUDIT_ACCOUNT = os.environ.get("CS_AUDIT_ACCOUNT")  # default: accounts[0]
AUDIT_CONTRACT_ADDRESS = os.environ.get("CS_AUDIT_CONTRACT_ADDRESS")

PACKAGE_DIR = Path(__file__).resolve().parent
CONTRACT_ARTIFACT = PACKAGE_DIR / "contracts" / "DeletionAuditLog.json"
STATE_DIR = Path(os.environ.get("CS_STATE_DIR", PACKAGE_DIR.parent / ".crypto_shredding_state"))

AUDIT_DEPLOYMENT_FILE = STATE_DIR / "audit_contract.json"
AUDIT_PENDING_FILE = STATE_DIR / "audit_pending.jsonl"

### Public anchoring: commits the local audit chain to a public Ethereum network.
ANCHOR_RPC_URL = os.environ.get("CS_ANCHOR_RPC_URL")               # e.g. a Sepolia RPC endpoint
ANCHOR_CHAIN_ID = int(os.environ.get("CS_ANCHOR_CHAIN_ID", "11155111"))
ANCHOR_CONTRACT_ADDRESS = os.environ.get("CS_ANCHOR_CONTRACT_ADDRESS")
ANCHOR_KEY_PARAM = os.environ.get("CS_ANCHOR_KEY_PARAM", "/ric/anchor/private-key")
ANCHOR_EXPLORER_URL = os.environ.get("CS_ANCHOR_EXPLORER_URL", "https://sepolia.etherscan.io")
ANCHOR_TX_TIMEOUT = int(os.environ.get("CS_ANCHOR_TX_TIMEOUT", "300"))
ANCHOR_ARTIFACT = PACKAGE_DIR / "contracts" / "AuditAnchor.json"
ANCHOR_DEPLOYMENT_FILE = STATE_DIR / "anchor_contract.json"
ANCHOR_RECEIPTS_FILE = STATE_DIR / "anchor_receipts.jsonl"


### Client factories (cached; boto3 low-level clients are thread-safe)
@lru_cache(maxsize=None)
def kms_client():
    return boto3.client("kms", region_name=REGION)


@lru_cache(maxsize=None)
def dynamodb_client():
    return boto3.client("dynamodb", region_name=REGION)


@lru_cache(maxsize=None)
def ssm_client():
    return boto3.client("ssm", region_name=REGION)


def reset_clients() -> None:
    """Drop cached clients (used by tests that swap in mocked AWS)."""
    kms_client.cache_clear()
    dynamodb_client.cache_clear()
    ssm_client.cache_clear()


def pg_connect(conninfo: str | None = None, *, read_only: bool = False):
    """Open a PostgreSQL connection."""
    import psycopg

    dsn = conninfo if conninfo is not None else os.environ.get("DATABASE_URL", "")
    conn = psycopg.connect(dsn, connect_timeout=10, autocommit=True)
    if read_only:
        conn.execute("SET default_transaction_read_only = on")
    return conn
