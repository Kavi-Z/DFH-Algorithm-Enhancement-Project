// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract DHKeyRegistry {
    struct KeyRecord {
        bytes32 keyHash;      // hash(g^a)
        uint256 timestamp;    // When it was registered
        uint256 expiryBlock;  // The block number when this key becomes invalid
        bool isActive;        // Boolean for manual revocation
    }

    // Maps an Ethereum address to their current DH key record
    mapping(address => KeyRecord) private registry;

    // Events for logging (useful for frontend/client tracking)
    event KeyRegistered(address indexed owner, bytes32 keyHash, uint256 time, uint256 expiryBlock);
    event KeyRevoked(address indexed owner);

    /**
     * @dev Alice calls this BEFORE the DH handshake to anchor her ephemeral key.
     * @param _keyHash The SHA-256 hash of her public key.
     * @param _lifespanBlocks How many blocks the key remains valid (e.g., 5760 blocks ≈ 1 day).
     */
    function registerKey(bytes32 _keyHash, uint256 _lifespanBlocks) external {
        registry[msg.sender] = KeyRecord({
            keyHash: _keyHash,
            timestamp: block.timestamp,
            expiryBlock: block.number + _lifespanBlocks,
            isActive: true
        });

        emit KeyRegistered(msg.sender, _keyHash, block.timestamp, registry[msg.sender].expiryBlock);
    }

    /**
     * @dev Bob calls this to verify Alice's key during the handshake.
     * @param _owner Alice's Ethereum address.
     * @param _receivedHash The SHA-256 hash of the DH public key Bob just received.
     */
    function verifyKey(address _owner, bytes32 _receivedHash) external view returns (bool) {
        KeyRecord memory record = registry[_owner];

        // 1. Check if the key exists and hasn't been manually revoked
        if (!record.isActive) {
            return false;
        }

        // 2. Enforce Key Rotation (Check if the key has expired)
        if (block.number > record.expiryBlock) {
            return false; 
        }

        // 3. Verify cryptographic binding
        return record.keyHash == _receivedHash;
    }

    /**
     * @dev Alice can manually revoke her key early if she suspects compromise.
     */
    function revokeKey() external {
        require(registry[msg.sender].isActive, "No active key to revoke");
        registry[msg.sender].isActive = false;
        
        emit KeyRevoked(msg.sender);
    }
}