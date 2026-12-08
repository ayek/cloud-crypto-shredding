# Cloud Crypto-Shredding
## Crypto-Shredding for GDPR-Compliant Data Deletion in Cloud Relational Databases: A Separate Key Store Architecture

---

## 1. Purpose

This is prototype for the research project. The aim is to demonstrate GDPR Article 17 erasure via envelope encryption crypto shredding on a cloud managed PostgreSQL database (with snapshots and WAL).

How it works:

- Each record's personal fields are encrypted with its own AES-256-GCM data key (DEK).
- Each DEK is wrapped by an AWS KMS key and stored in DynamoDB, outside the database.
- When a row is deleted the DEK is removed making the data in snapshots/WAL copies undecryptable.
- Each deletion is hashed (SHA-256) and written to a local Ganache (Ethereum) chain as an audit record.

All data is synthetic (Faker). No real personal data is used.

---

## 2. Requirements

- Python 3.10 or later
- PostgreSQL 18 (tested on AWS RDS, db.t4g.micro, eu-west-1)
- AWS account with a KMS key, a DynamoDB key table and an IAM role for the app
- Ganache (local Ethereum test chain) on port 8545
- pgbench (PostgreSQL client tools)

Python packages: `cryptography`, `boto3`, `psycopg2-binary`, `web3`, `Faker`, `pytest` (see `requirements.txt` if present).

---
## 3. Setup
### 3.1 AWS resources (region eu-west-1)

- VPC (Custom VPC with public and private subnets)
- KMS key (Symmetric customer managed key)
- DynamoDB table
- RDS (PostgreSQL)
- EC2
- IAM role

### 3.2 Database schema

   ```bash
   psql -f docs/schema_encrypted.sql
   psql -f docs/schema_deletion_log.sql
   ```

### 3.3 Install dependencies:

   ```bash
   python -m venv venv
   source venv/bin/activate
   pip install -r crypto_shredding/requirements.txt
   ```

### 3.4 Ganache (audit chain)

    ```bash
    npm install -g ganache
    ganache --database.dbPath ./ganache_db --wallet.deterministic
    ```

---

## 4. Running the Experiments

Run all commands from the project root.

### Experiment 1: snapshot irrecoverability

```bash
python experiments/exp1_snapshot.py prepare
python experiments/exp1_snapshot.py delete --snapshot <snapshot-name>
# restore the snapshot as a new RDS instance, then:
python experiments/exp1_snapshot.py check --host <restored-host> --snapshot <snapshot-name>
python experiments/exp1_snapshot.py report
```

### Experiment 2: point-in-time recovery (RDS)

Same script as Experiment 1. Restore `ricdb` to a time before the deletion (RDS: Actions > Restore to point in time).

### Experiment 3: performance overhead

```bash
python experiments/exp3_performance.py     # full path
# pgbench files in pgb/ (PostgreSQL statements only)
python experiments/exp3_bystander.py       # accuracy of non-deleted records
python experiments/exp3_readwrite.py run   # read/write overhead
```

### Experiment 4: audit trail integrity

```bash
python experiments/exp4_integrity.py       # method 1: hash recomputation (read-only)
python experiments/exp4_tamper.py          # method 2: modification attempts
```

### Tests and key check

```bash
pytest
python -m crypto_shredding.keycheck