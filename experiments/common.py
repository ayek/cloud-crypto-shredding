"""helpers shared by the experiment scripts"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import platform
import socket
from datetime import datetime, timezone
from pathlib import Path

from crypto_shredding import config

PROJECT_DIR = Path(__file__).resolve().parents[1]
RESULTS_DIR = Path(os.environ.get("CS_RESULTS_DIR", PROJECT_DIR / "results"))

### Time/ files
def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_iso(text: str) -> datetime:
    dt = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def save_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    tmp.replace(path)


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_csv(path: Path, rows: list[dict], fieldnames: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = fieldnames or (list(rows[0].keys()) if rows else [])
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def append_csv(path: Path, row: dict, fieldnames: list[str]) -> None:
    """Append one row; rewrites the file if an earlier row has the same 'label'."""
    rows = []
    if path.exists():
        with open(path, newline="", encoding="utf-8") as f:
            rows = [r for r in csv.DictReader(f) if r.get("label") != row.get("label")]
    rows.append(row)
    write_csv(path, rows, fieldnames)


def say(msg: str = "") -> None:
    print(msg, flush=True)


### Run metadata
def code_fingerprint() -> str:
    """SHA-256 over the crypto_shredding and experiments source files"""
    h = hashlib.sha256()
    for folder in ("crypto_shredding", "experiments"):
        for p in sorted((PROJECT_DIR / folder).glob("*.py")):
            h.update(p.name.encode())
            h.update(p.read_bytes())
    return h.hexdigest()[:16]


def db_info(conn) -> dict:
    with conn.cursor() as cur:
        version = cur.execute("SHOW server_version").fetchone()[0]
        dbname = cur.execute("SELECT current_database()").fetchone()[0]
        server_now = cur.execute("SELECT now()").fetchone()[0]
    return {"server_version": version, "database": dbname, "server_time": iso(server_now)}


def run_metadata() -> dict:
    return {
        "code_fingerprint": code_fingerprint(),
        "python": platform.python_version(),
        "client_host": socket.gethostname(),
        "aws_region": config.REGION,
        "kms_key_alias": config.KMS_KEY_ALIAS,
        "dek_table": config.DEK_TABLE_NAME,
    }

### Read-only AWS evidence
def _rds():
    import boto3
    return boto3.client("rds", region_name=config.REGION)


def _not_available(exc) -> dict:
    return {"available": False, "reason": f"{type(exc).__name__}: {str(exc)[:160]}"}


def rds_snapshot_info(snapshot_name: str) -> dict:
    """Manual or automated snapshot ('rds:ricdb-2026-10-05-03-10')."""
    try:
        snaps = _rds().describe_db_snapshots(DBSnapshotIdentifier=snapshot_name)["DBSnapshots"]
        s = snaps[0]
        return {
            "available": True,
            "snapshot": s["DBSnapshotIdentifier"],
            "type": s.get("SnapshotType"),
            "status": s.get("Status"),
            "source_instance": s.get("DBInstanceIdentifier"),
            "create_time": iso(s.get("SnapshotCreateTime")),
            "engine": f"{s.get('Engine')} {s.get('EngineVersion')}",
            "encrypted_storage": s.get("Encrypted"),
        }
    except Exception as exc:  # AccessDenied, not found, no network ...
        return _not_available(exc)


def rds_snapshots_for(instance: str) -> list[dict] | dict:
    try:
        out = []
        for kind in ("manual", "automated"):
            for s in _rds().describe_db_snapshots(DBInstanceIdentifier=instance,
                                                  SnapshotType=kind)["DBSnapshots"]:
                out.append({"snapshot": s["DBSnapshotIdentifier"], "type": kind,
                            "status": s.get("Status"), "create_time": iso(s.get("SnapshotCreateTime"))})
        return sorted(out, key=lambda s: s["create_time"] or "")
    except Exception as exc:
        return _not_available(exc)


def rds_instance_info(endpoint_or_id: str) -> dict:
    """DB instance details"""
    try:
        for db in _rds().describe_db_instances()["DBInstances"]:
            if endpoint_or_id in (db["DBInstanceIdentifier"], db.get("Endpoint", {}).get("Address")):
                return {
                    "available": True,
                    "instance": db["DBInstanceIdentifier"],
                    "class": db.get("DBInstanceClass"),
                    "engine": f"{db.get('Engine')} {db.get('EngineVersion')}",
                    "created": iso(db.get("InstanceCreateTime")),
                    "publicly_accessible": db.get("PubliclyAccessible"),
                    "subnet_group": db.get("DBSubnetGroup", {}).get("DBSubnetGroupName"),
                    "security_groups": [g.get("VpcSecurityGroupId") for g in db.get("VpcSecurityGroups", [])],
                    "backup_retention_days": db.get("BackupRetentionPeriod"),
                    "latest_restorable_time": iso(db.get("LatestRestorableTime")),
                }
        return {"available": False, "reason": f"no DB instance matches {endpoint_or_id}"}
    except Exception as exc:
        return _not_available(exc)


def key_store_protection() -> dict:
    """Replicate and protect DEK table:"""
    out = {"deletion_protection": None, "pitr_off": None, "no_on_demand_backups": None, "details": {}}
    ddb = config.dynamodb_client()
    try:
        t = ddb.describe_table(TableName=config.DEK_TABLE_NAME)["Table"]
        out["deletion_protection"] = bool(t.get("DeletionProtectionEnabled", False))
        out["details"]["replicas"] = [r.get("RegionName") for r in t.get("Replicas", [])]
    except Exception as exc:
        out["details"]["describe_table"] = f"{type(exc).__name__}"
    pitr = dynamodb_pitr_status()
    if pitr.get("available"):
        out["pitr_off"] = pitr.get("pitr") != "ENABLED"
    else:
        out["details"]["pitr"] = pitr.get("reason", "")[:80]
    out.update(_resource_policy_checks(ddb))
    try:
        backups = ddb.list_backups(TableName=config.DEK_TABLE_NAME).get("BackupSummaries", [])
        out["no_on_demand_backups"] = len(backups) == 0
        out["details"]["on_demand_backups"] = len(backups)
    except Exception as exc:
        out["details"]["list_backups"] = f"{type(exc).__name__}"
    return out


_COPY_ACTIONS = {"dynamodb:createbackup", "dynamodb:updatecontinuousbackups",
                 "dynamodb:restoretabletopointintime", "dynamodb:exporttabletopointintime"}


def _resource_policy_checks(ddb) -> dict:
    """Check resource-based policy"""
    res = {"policy_denies_key_copies": None, "policy_restricts_delete": None}
    try:
        arn = ddb.describe_table(TableName=config.DEK_TABLE_NAME)["Table"]["TableArn"]
        doc = json.loads(ddb.get_resource_policy(ResourceArn=arn)["Policy"])
    except Exception as exc:
        name = type(exc).__name__
        code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
        if "PolicyNotFound" in code or "ResourceNotFound" in code:
            return {"policy_denies_key_copies": False, "policy_restricts_delete": False}
        res["policy_error"] = code or name
        return res
    denied_all, denied_some = set(), set()
    for st in doc.get("Statement", []):
        if st.get("Effect") != "Deny":
            continue
        acts = st.get("Action", [])
        acts = {a.lower() for a in ([acts] if isinstance(acts, str) else acts)}
        (denied_some if st.get("Condition") else denied_all).update(acts)
    res["policy_denies_key_copies"] = _COPY_ACTIONS <= denied_all or "dynamodb:*" in denied_all
    res["policy_restricts_delete"] = bool({"dynamodb:deletetable", "dynamodb:*"} & (denied_all | denied_some))
    return res


def dynamodb_pitr_status() -> dict:
    """PITR status of DynamoDB"""
    try:
        r = config.dynamodb_client().describe_continuous_backups(TableName=config.DEK_TABLE_NAME)
        desc = r["ContinuousBackupsDescription"]
        pitr = desc.get("PointInTimeRecoveryDescription", {}).get("PointInTimeRecoveryStatus")
        return {"available": True, "continuous_backups": desc.get("ContinuousBackupsStatus"), "pitr": pitr}
    except Exception as exc:
        return _not_available(exc)

### Statistics
def _binom_cdf(k: int, n: int, p: float) -> float:
    if p <= 0:
        return 1.0
    if p >= 1:
        return 1.0 if k >= n else 0.0
    lp, lq = math.log(p), math.log1p(-p)
    return min(1.0, sum(math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
                                 + i * lp + (n - i) * lq) for i in range(0, k + 1)))


def clopper_pearson(k: int, n: int, conf: float = 0.95) -> tuple[float, float]:
    """Calculatetwo-sided confidence interval for a proportion."""
    if n == 0:
        return (float("nan"), float("nan"))
    half = (1 - conf) / 2

    def bisect(too_low) -> float:
        lo, hi = 0.0, 1.0
        for _ in range(60):
            mid = (lo + hi) / 2
            if too_low(mid):
                lo = mid
            else:
                hi = mid
        return (lo + hi) / 2

    # lower: smallest p with P(X >= k | p) >= alpha/2
    lower = 0.0 if k == 0 else bisect(lambda p: 1 - _binom_cdf(k - 1, n, p) < half)
    # upper: largest p with P(X <= k | p) >= alpha/2
    upper = 1.0 if k == n else bisect(lambda p: _binom_cdf(k, n, p) > half)
    return (lower, upper)


def pct(k: int, n: int) -> float | None:
    return round(100.0 * k / n, 2) if n else None
