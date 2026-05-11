"""
public_key.py - Public Key Cryptosystem Module
Part of: Secure Communication Suite

Implements RSA asymmetric encryption for:
  - Key pair generation
  - Public-key encryption
  - Private-key decryption
  - Digital signing & verification
  - Secure session-key exchange (hybrid encryption with AES)
"""

import os
import base64
import json
import threading
import queue
from typing import Optional, Tuple

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Signature import pss
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes


# Core RSA helpers

def generate_rsa_keypair(bits: int = 2048) -> Tuple[RSA.RsaKey, RSA.RsaKey]:
  
    private_key = RSA.generate(bits)
    public_key = private_key.publickey()
    return private_key, public_key


def export_key_pem(key: RSA.RsaKey, passphrase: Optional[bytes] = None) -> bytes:
   
    if passphrase:
        return key.export_key(format="PEM", passphrase=passphrase,
                              pkcs=8, protection="scryptAndAES128-CBC")
    return key.export_key(format="PEM")


def import_key_pem(pem_data: bytes, passphrase: Optional[bytes] = None) -> RSA.RsaKey:
   
    return RSA.import_key(pem_data, passphrase=passphrase)


# Hybrid encryption  (RSA-OAEP wraps an AES-EAX session key)

def encrypt_hybrid(plaintext: bytes, recipient_public_key: RSA.RsaKey) -> dict:
    """
    Hybrid encryption: encrypt *plaintext* with a random AES-256 session key,
    then RSA-OAEP-encrypt that session key for the recipient.
    """
    # 1. Generate a fresh 256-bit AES session key
    session_key = get_random_bytes(32)

    # 2. RSA-OAEP-encrypt the session key
    rsa_cipher = PKCS1_OAEP.new(recipient_public_key, hashAlgo=SHA256)
    encrypted_session_key = rsa_cipher.encrypt(session_key)

    # 3. AES-EAX-encrypt the actual message
    aes_cipher = AES.new(session_key, AES.MODE_EAX)
    ciphertext, tag = aes_cipher.encrypt_and_digest(plaintext)

    return {
        "encrypted_session_key": base64.b64encode(encrypted_session_key).decode(),
        "nonce":                 base64.b64encode(aes_cipher.nonce).decode(),
        "tag":                   base64.b64encode(tag).decode(),
        "ciphertext":            base64.b64encode(ciphertext).decode(),
    }


def decrypt_hybrid(payload: dict, recipient_private_key: RSA.RsaKey) -> bytes:
   
    encrypted_session_key = base64.b64decode(payload["encrypted_session_key"])
    nonce                  = base64.b64decode(payload["nonce"])
    tag                    = base64.b64decode(payload["tag"])
    ciphertext             = base64.b64decode(payload["ciphertext"])

    # 1. Recover the AES session key
    rsa_cipher   = PKCS1_OAEP.new(recipient_private_key, hashAlgo=SHA256)
    session_key  = rsa_cipher.decrypt(encrypted_session_key)

    # 2. Decrypt + verify integrity
    aes_cipher   = AES.new(session_key, AES.MODE_EAX, nonce=nonce)
    plaintext    = aes_cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext


# Digital signatures (RSA-PSS + SHA-256)

def sign_message(message: bytes, private_key: RSA.RsaKey) -> bytes:
    
    # Sign *message* with the sender's RSA private key (PSS scheme, SHA-256).
    h = SHA256.new(message)
    signature = pss.new(private_key).sign(h)
    return signature


def verify_signature(message: bytes, signature: bytes,
                     sender_public_key: RSA.RsaKey) -> bool:
    
    # Verify an RSA-PSS signature.
    h = SHA256.new(message)
    try:
        pss.new(sender_public_key).verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False



# Signed & encrypted envelope  

def create_signed_envelope(plaintext: bytes,
                            sender_private_key: RSA.RsaKey,
                            recipient_public_key: RSA.RsaKey) -> str:

    signature = sign_message(plaintext, sender_private_key)

    bundle = json.dumps({
        "message":   base64.b64encode(plaintext).decode(),
        "signature": base64.b64encode(signature).decode(),
    }).encode()

    payload = encrypt_hybrid(bundle, recipient_public_key)
    return json.dumps(payload)


def open_signed_envelope(envelope_json: str,
                          recipient_private_key: RSA.RsaKey,
                          sender_public_key: RSA.RsaKey) -> bytes:

    # Decrypt and verify a signed envelope created by :func:`create_signed_envelope`.

    payload = json.loads(envelope_json)
    bundle  = decrypt_hybrid(payload, recipient_private_key)

    parts     = json.loads(bundle)
    plaintext = base64.b64decode(parts["message"])
    signature = base64.b64decode(parts["signature"])

    if not verify_signature(plaintext, signature, sender_public_key):
        raise ValueError("Signature verification failed – message may be tampered.")

    return plaintext


# Thread-based worker  


class PublicKeyWorker(threading.Thread):
    
    # Async worker thread for RSA hybrid encryption / decryption.

    def __init__(self,
                 input_queue:  queue.Queue,
                 result_queue: queue.Queue) -> None:
        super().__init__(daemon=True)
        self.input_queue  = input_queue
        self.result_queue = result_queue

    def run(self) -> None:
        while True:
            item = self.input_queue.get()
            if item is None:
                break

            result_id = item.get("result_id")
            try:
                op = item["op"]
                if op == "encrypt":
                    out = encrypt_hybrid(item["data"], item["pub_key"])
                    self.result_queue.put({"result_id": result_id,
                                           "result": json.dumps(out),
                                           "error": None})
                elif op == "decrypt":
                    payload = json.loads(item["data"])
                    plaintext = decrypt_hybrid(payload, item["priv_key"])
                    self.result_queue.put({"result_id": result_id,
                                           "result": plaintext,
                                           "error": None})
                else:
                    raise ValueError(f"Unknown operation: {op!r}")
            except Exception as exc:
                self.result_queue.put({"result_id": result_id,
                                        "result": None,
                                        "error": str(exc)})


# Key persistence helpers

def save_keypair(private_key: RSA.RsaKey,
                 private_path: str,
                 public_path: str,
                 passphrase: Optional[bytes] = None) -> None:
    
    os.makedirs(os.path.dirname(private_path) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(public_path)  or ".", exist_ok=True)

    with open(private_path, "wb") as f:
        f.write(export_key_pem(private_key, passphrase=passphrase))
    # Restrict permissions on private key file (Unix)
    try:
        os.chmod(private_path, 0o600)
    except AttributeError:
        pass  # Windows – skip

    with open(public_path, "wb") as f:
        f.write(export_key_pem(private_key.publickey()))


def load_private_key(path: str, passphrase: Optional[bytes] = None) -> RSA.RsaKey:
    """Load a private key from a PEM file."""
    with open(path, "rb") as f:
        return import_key_pem(f.read(), passphrase=passphrase)


def load_public_key(path: str) -> RSA.RsaKey:
    """Load a public key from a PEM file."""
    with open(path, "rb") as f:
        return import_key_pem(f.read())
    



# ---------------------------------------------------------------------------
# Quick self-test / demo
# ---------------------------------------------------------------------------

# if __name__ == "__main__":


#     alice_priv, alice_pub = generate_rsa_keypair(2048)
#     bob_priv,   bob_pub   = generate_rsa_keypair(2048)

#     message = b"Hello Bob! This is a confidential message from Alice."

#     payload_json = create_signed_envelope(message, alice_priv, bob_pub)
#     recovered = open_signed_envelope(payload_json, bob_priv, alice_pub)

#     # --- Worker thread demo ---
#     in_q, out_q = queue.Queue(), queue.Queue()
#     worker = PublicKeyWorker(in_q, out_q)
#     worker.start()

#     in_q.put({"op": "encrypt", "data": b"Secret via worker", "pub_key": bob_pub, "result_id": 1})
#     result = out_q.get()

#     in_q.put({"op": "decrypt", "data": result["result"], "priv_key": bob_priv, "result_id": 2})
#     result2 = out_q.get()

#     in_q.put(None)  # stop worker
#     worker.join()
