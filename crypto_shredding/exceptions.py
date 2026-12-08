"""Explicit result types for the crypto-shredding pipeline"""


class CryptoShreddingError(Exception):
    """Base class for all package errors."""

class RecordNotFoundError(CryptoShreddingError, LookupError):
    """No row with this record_id exists in PostgreSQL."""

    def __init__(self, record_id: str):
        self.record_id = record_id
        super().__init__(f"No record with record_id {record_id} in personal_records.")


class RecordAlreadyExistsError(CryptoShreddingError):
    """This record_id is already used"""

    def __init__(self, record_id: str):
        self.record_id = record_id
        super().__init__(f"record_id {record_id} already exists (or was crypto-shredded).")


class RecordShreddedError(CryptoShreddingError):
    """The record's wrapped DEK is gone from DynamoDB and any remaining copy is permanently unreadable."""

    status = "shredded"

    def __init__(self, record_id: str, dek_id: str):
        self.record_id = record_id
        self.dek_id = dek_id
        super().__init__(
            f"Record {record_id} is crypto-shredded: wrapped DEK {dek_id} "
            f"no longer exists in DynamoDB, so no copy of its ciphertext can be decrypted."
        )

    def as_dict(self) -> dict:
        return {"status": self.status, "record_id": self.record_id, "dek_id": self.dek_id}


class DecryptionIntegrityError(CryptoShreddingError):
    """The DEK exists but decryption failed (AES-GCM tag mismatch or KMS refused to unwrap)"""


class DekOwnershipMismatchError(CryptoShreddingError):
    """The DynamoDB item for a dek_id points at a different record_id."""


class ShredVerificationError(CryptoShreddingError):
    """Deleted key still found in DynamoDB"""


class SchemaMismatchError(CryptoShreddingError):
    """personal_records does not have the encrypted schema"""


class AuditUnavailableError(CryptoShreddingError):
    """Ganache/ the audit contract could not be reached"""


class AnchorError(CryptoShreddingError):
    """Public anchoring is not configured, unreachable, or inconsistent"""
