import time
import os
import hashlib
from web3 import Web3
from dh_client import BlockchainDHNode
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- Configuration ---
# Match this to your Ganache instance (7545 for UI, 8545 for CLI)
RPC_URL = "http://127.0.0.1:8545" 
# This points to the artifact Truffle generated
CONTRACT_JSON_PATH = "../blockchain/build/contracts/DHKeyRegistry.json"

def run_simulation():
    w3 = Web3(Web3.HTTPProvider(RPC_URL))
    if not w3.is_connected():
        print("❌ Error: Cannot connect to Ganache. Is it running?")
        return

    accounts = w3.eth.accounts
    alice_address = accounts[1]
    bob_address = accounts[2]
    attacker_address = accounts[3]

    print("\n" + "="*50)
    print("🚀 INITIALIZING BLOCKCHAIN DH NODES")
    print("="*50)
    
    alice = BlockchainDHNode("Alice", RPC_URL, alice_address, CONTRACT_JSON_PATH)
    bob = BlockchainDHNode("Bob", RPC_URL, bob_address, CONTRACT_JSON_PATH)
    attacker = BlockchainDHNode("Attacker", RPC_URL, attacker_address, CONTRACT_JSON_PATH)

    print("\n" + "="*50)
    print("✅ SCENARIO 1: LEGITIMATE SECURE HANDSHAKE & MESSAGING")
    print("="*50)
    
    # 1. Alice and Bob generate keys and register them on the Blockchain
    alice_pub_bytes = alice.generate_ephemeral_keys()
    alice.register_key_on_chain(lifespan_blocks=100)
    
    bob_pub_bytes = bob.generate_ephemeral_keys()
    bob.register_key_on_chain(lifespan_blocks=100)
    time.sleep(1)

    print("\n--- Handshake Commences ---")
    print("Alice sends public key to Bob...")
    print("Bob sends public key to Alice...")

    # 2. Verify identity via Blockchain
    is_alice_verified = bob.verify_peer(alice_address, alice_pub_bytes)
    is_bob_verified = alice.verify_peer(bob_address, bob_pub_bytes)

    # 3. Create Shared Secret and perform Secure Messaging
    if is_alice_verified and is_bob_verified:
        secret_alice = alice.derive_shared_secret(bob.public_key)
        secret_bob = bob.derive_shared_secret(alice.public_key)
        
        if secret_alice == secret_bob:
            print(f"\n🎉 SUCCESS: Both parties derived the identical shared secret!")
            
            # --- NEW: Secure Messaging Phase using AES-GCM ---
            print("\n" + "-"*40)
            print("✉️ SECURE MESSAGING PHASE (AES-GCM)")
            print("-"*40)
            
            # Derive a 32-byte AES key from the Diffie-Hellman secret
            aes_key = hashlib.sha256(secret_alice).digest()
            
            # Bob writes a message
            message = b"Secret Project File: Final_Report_v1.pdf"
            print(f"[Bob] Original message to send: '{message.decode('utf-8')}'")
            
            # Bob encrypts the message
            nonce = os.urandom(12)
            aesgcm = AESGCM(aes_key)
            ciphertext = aesgcm.encrypt(nonce, message, None)
            print(f"[Bob] 🔒 Data sent over internet (Ciphertext): 0x{ciphertext.hex()[:40]}...")
            time.sleep(1)
            
            # Alice decrypts the message
            print("\n[Alice] 📥 Data received. Decrypting...")
            aesgcm_alice = AESGCM(aes_key) # Alice has the exact same key
            try:
                decrypted_message = aesgcm_alice.decrypt(nonce, ciphertext, None)
                print(f"[Alice] 🔓 Successfully decrypted: '{decrypted_message.decode('utf-8')}'")
            except Exception as e:
                print("[Alice] 🚨 Decryption failed!")


    print("\n\n" + "="*50)
    print("🚨 SCENARIO 2: MAN-IN-THE-MIDDLE (MITM) ATTACK")
    print("="*50)

    alice_pub_bytes_new = alice.generate_ephemeral_keys()
    alice.register_key_on_chain()
    attacker_pub_bytes = attacker.generate_ephemeral_keys()

    print("\n--- The Interception ---")
    print("[Attacker] Intercepts Alice's message to Bob!")
    print("[Attacker] Drops Alice's public key.")
    print("[Attacker] Sends their OWN public key to Bob, claiming it is from Alice's address.")
    time.sleep(1)

    print("\n--- Bob's Verification ---")
    is_attacker_verified = bob.verify_peer(alice_address, attacker_pub_bytes)

    if not is_attacker_verified:
        print("\n🛡️ ATTACK DEFEATED: Bob recognized the public key hash did not match the blockchain registry.")
        print("🛡️ Connection dropped. Secret was NOT derived. No messages can be sent.")

if __name__ == "__main__":
    run_simulation()