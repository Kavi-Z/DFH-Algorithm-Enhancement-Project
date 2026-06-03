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

        if not self.w3.is_connected():
            raise Exception(f"[{self.name}] ❌ Cannot connect to blockchain")

        with open(contract_json_path, 'r') as file:
            artifact = json.load(file)

        self.abi = artifact["abi"]
        networks = artifact.get("networks", {})

        chain_id = str(self.w3.eth.chain_id)

        print(f"[{self.name}] Detected chain id: {chain_id}")
        print(f"[{self.name}] Available networks: {list(networks.keys())}")

        if chain_id not in networks:
            raise Exception(
                f"[{self.name}] ❌ Contract not deployed on this network ({chain_id})"
            )

        self.contract_address = networks[chain_id]["address"]
        print(f"[{self.name}] Contract address: {self.contract_address}")

        code = self.w3.eth.get_code(self.contract_address)
        if len(code) == 0:
            raise Exception(f"[{self.name}] ❌ No contract found at address!")

        self.contract = self.w3.eth.contract(
            address=self.contract_address,
            abi=self.abi
        )

        self.private_key = None
        self.public_key = None
        self.public_bytes = None
        self.shared_secret = None

    # ---------------- KEY GENERATION ----------------
    def generate_ephemeral_keys(self):
        print(f"[{self.name}] Generating new ECDH keypair...")

        self.private_key = generate_private_key(SECP256R1())
        self.public_key = self.private_key.public_key()

        self.public_bytes = self.public_key.public_bytes(
            Encoding.X962,
            PublicFormat.UncompressedPoint
        )

        return self.public_bytes

    # ---------------- REGISTER ON CHAIN ----------------
    def register_key_on_chain(self, lifespan_blocks=5760):
        key_hash = hashlib.sha256(self.public_bytes).digest()
        key_hash_bytes32 = key_hash.ljust(32, b'\x00')[:32]

        print(f"[{self.name}] Registering key hash to blockchain...")

        tx_hash = self.contract.functions.registerKey(
            key_hash_bytes32,
            lifespan_blocks
        ).transact({
            "from": self.account,
            "gas": 3000000
        })

        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)

        if receipt.status != 1:
            raise Exception(f"[{self.name}] ❌ Transaction failed")

        print(f"[{self.name}] ✅ Key registered successfully!")

    # ---------------- VERIFY PEER ----------------
    def verify_peer(self, peer_address, received_pubkey_bytes):
        print(f"[{self.name}] Verifying peer {peer_address} on-chain...")

        received_hash = hashlib.sha256(received_pubkey_bytes).digest()
        received_hash_bytes32 = received_hash.ljust(32, b'\x00')[:32]

        print(f"[{self.name}] 🔍 Key hash: 0x{received_hash_bytes32.hex()[:12]}...")

        try:
            is_valid = self.contract.functions.verifyKey(
                peer_address,
                received_hash_bytes32
            ).call()

        except Exception as e:
            print(f"[{self.name}] ❌ Contract call failed: {str(e)}")
            return False

        if is_valid:
            print(f"[{self.name}] ✅ Peer verification PASSED")
            return True
        else:
            print(f"[{self.name}] 🚨 Peer verification FAILED")
            return False

    # ---------------- DIFFIE HELLMAN ----------------
    def derive_shared_secret(self, peer_public_key):
        self.shared_secret = self.private_key.exchange(
            ECDH(),
            peer_public_key
        )

        print(f"[{self.name}] Shared secret derived successfully.")
        return self.shared_secret





# ganache --chain.chainId 1337 --networkId 1337
# truffle migrate --reset
# python simulation.py