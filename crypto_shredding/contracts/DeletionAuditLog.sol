// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract DeletionAuditLog {
    struct Entry {
        bytes32 eventHash;      // SHA-256(record_id|dek_id|deleted_at)
        uint256 blockTimestamp; // block entry time
        address recorder;       // submitted entry account
    }

    // recordKey = SHA-256(record_id)
    mapping(bytes32 => Entry) private entries;
    uint256 public entryCount;

    event DeletionRecorded(
        bytes32 indexed recordKey,
        bytes32 eventHash,
        string deletedAt,
        address indexed recorder,
        uint256 blockTimestamp
    );

    function recordDeletion(bytes32 recordKey, bytes32 eventHash, string calldata deletedAt) external {
        require(eventHash != bytes32(0), "DeletionAuditLog: empty event hash");
        require(
            entries[recordKey].eventHash == bytes32(0),
            "DeletionAuditLog: entry already exists (append-only)"
        );
        entries[recordKey] = Entry(eventHash, block.timestamp, msg.sender);
        entryCount += 1;
        emit DeletionRecorded(recordKey, eventHash, deletedAt, msg.sender, block.timestamp);
    }

    function getDeletion(bytes32 recordKey)
        external
        view
        returns (bytes32 eventHash, uint256 blockTimestamp, address recorder)
    {
        Entry storage e = entries[recordKey];
        return (e.eventHash, e.blockTimestamp, e.recorder);
    }
}
