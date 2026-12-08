// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract AuditAnchor {
    struct Anchor {
        bytes32 merkleRoot;
        bytes32 localBlockHash;
        uint64 fromBlock;
        uint64 toBlock;
        uint32 eventCount;
        uint64 anchoredAt;     // public block timestamp
    }

    address public immutable owner;
    address public immutable localAuditContract;  // DeletionAuditLog on the local chain
    uint256 public immutable localChainId;
    Anchor[] private anchors;

    event Anchored(
        uint256 indexed anchorId,
        bytes32 merkleRoot,
        bytes32 localBlockHash,
        uint64 fromBlock,
        uint64 toBlock,
        uint32 eventCount
    );

    constructor(address _localAuditContract, uint256 _localChainId) {
        owner = msg.sender;
        localAuditContract = _localAuditContract;
        localChainId = _localChainId;
    }

    function anchor(
        bytes32 merkleRoot,
        bytes32 localBlockHash,
        uint64 fromBlock,
        uint64 toBlock,
        uint32 eventCount
    ) external returns (uint256 anchorId) {
        require(msg.sender == owner, "AuditAnchor: only owner");
        require(localBlockHash != bytes32(0), "AuditAnchor: empty block hash");
        require(toBlock >= fromBlock, "AuditAnchor: bad range");
        uint64 expectedFrom = anchors.length == 0 ? 0 : anchors[anchors.length - 1].toBlock + 1;
        require(fromBlock == expectedFrom, "AuditAnchor: ranges must be contiguous");

        anchors.push(Anchor(merkleRoot, localBlockHash, fromBlock, toBlock, eventCount, uint64(block.timestamp)));
        anchorId = anchors.length - 1;
        emit Anchored(anchorId, merkleRoot, localBlockHash, fromBlock, toBlock, eventCount);
    }

    function anchorCount() external view returns (uint256) {
        return anchors.length;
    }

    function getAnchor(uint256 anchorId) external view returns (Anchor memory) {
        return anchors[anchorId];
    }
}
