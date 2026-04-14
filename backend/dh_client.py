import json
import hashlib
from web3 import Web3
from cryptography.hazmat.primitives.asymmetric.ec import (
    generate_private_key, SECP256R1, ECDH
)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat
)

class BlockchainDHNode:
    def __init__(self, name, rpc_url, account_address, contract_json_path):
        self.name = name
        self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        self.account = account_address
        
        # 1. Load the Truffle Artifact (The Bridge between npm and pip)
        with open(contract_json_path, 'r') as file:
            artifact = json.load(file)
            
        self.abi = artifact['abi']
        # Dynamically get the deployed contract address from the Truffle build
        network_id = list(artifact['networks'].keys())[0]
        self.contract_address = artifact['networks'][network_id]['address']
        
        self.contract = self.w3.eth.contract(address=self.contract_address, abi=self.abi)
        
        # Cryptographic keys
        self.private_key = None
        self.public_key = None
        self.public_bytes = None
        self.shared_secret = None

    def generate_ephemeral_keys(self):
        """Generates fresh Diffie-Hellman keys for a new session."""
        print(f"[{self.name}] Generating new ECDH keypair...")
        self.private_key = generate_private_key(SECP256R1())
        self.public_key = self.private_key.public_key()
        self.public_bytes = self.public_key.public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )
        return self.public_bytes

    def register_key_on_chain(self, lifespan_blocks=5760):
        """Hashes the public key and anchors it to the smart contract."""
        key_hash = hashlib.sha256(self.public_bytes).digest()
        key_hash_bytes32 = key_hash.ljust(32, b'\x00')[:32]
        
        print(f"[{self.name}] Registering key hash to blockchain...")
        
        # Build and send transaction
        tx_hash = self.contract.functions.registerKey(
            key_hash_bytes32, lifespan_blocks
        ).transact({'from': self.account})
        
        # Wait for mining
        self.w3.eth.wait_for_transaction_receipt(tx_hash)
        print(f"[{self.name}] ✅ Key registered successfully!")

    def verify_peer(self, peer_address, received_pubkey_bytes):
        """Queries the blockchain to verify if the received key is legitimate."""
        print(f"[{self.name}] Verifying peer {peer_address} on-chain...")
        received_hash = hashlib.sha256(received_pubkey_bytes).digest()
        received_hash_bytes32 = received_hash.ljust(32, b'\x00')[:32]
        print(f"[{self.name}] 🔍 Attacker's Key: 0x{received_hash_bytes32.hex()[:12]}...")
        
        # Call the view function (costs no gas)
        is_valid = self.contract.functions.verifyKey(
            peer_address, received_hash_bytes32
        ).call()
        
        if is_valid:
            print(f"[{self.name}] ✅ Peer verification PASSED. No MITM detected.")
            return True
        else:
            print(f"[{self.name}] 🚨 WARNING: Peer verification FAILED! Possible MITM attack.")
            return False

    def derive_shared_secret(self, peer_public_key):
        """Computes the final shared AES key."""
        self.shared_secret = self.private_key.exchange(ECDH(), peer_public_key)
        print(f"[{self.name}] Shared secret derived successfully.")
        return self.shared_secret