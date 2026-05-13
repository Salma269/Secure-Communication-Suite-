
import base64
import json
import threading
import queue

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Signature import pss
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes


def encrypt_hybrid(plaintext: bytes, recipient_public_key: RSA.RsaKey) -> dict:
  
    session_key = get_random_bytes(32)   # ephemeral — never stored

    rsa_cipher = PKCS1_OAEP.new(recipient_public_key, hashAlgo=SHA256)
    encrypted_session_key = rsa_cipher.encrypt(session_key)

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
    nonce                 = base64.b64decode(payload["nonce"])
    tag                   = base64.b64decode(payload["tag"])
    ciphertext            = base64.b64decode(payload["ciphertext"])

    rsa_cipher  = PKCS1_OAEP.new(recipient_private_key, hashAlgo=SHA256)
    session_key = rsa_cipher.decrypt(encrypted_session_key)

    aes_cipher = AES.new(session_key, AES.MODE_EAX, nonce=nonce)
    return aes_cipher.decrypt_and_verify(ciphertext, tag)



# Digital signatures (RSA-PSS + SHA-256)

def sign_message(message: bytes, private_key: RSA.RsaKey) -> bytes:
   
    h = SHA256.new(message)
    return pss.new(private_key).sign(h)


def verify_signature(message: bytes, signature: bytes,
                     sender_public_key: RSA.RsaKey) -> bool:
   
    h = SHA256.new(message)
    try:
        pss.new(sender_public_key).verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False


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
  
    payload   = json.loads(envelope_json)
    bundle    = decrypt_hybrid(payload, recipient_private_key)

    parts     = json.loads(bundle)
    plaintext = base64.b64decode(parts["message"])
    signature = base64.b64decode(parts["signature"])

    if not verify_signature(plaintext, signature, sender_public_key):
        raise ValueError("Signature verification failed – message may be tampered.")

    return plaintext

class PublicKeyWorker(threading.Thread):


    def __init__(self, input_queue: queue.Queue,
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
                    self.result_queue.put({
                        "result_id": result_id,
                        "result":    json.dumps(out),
                        "error":     None,
                    })
                elif op == "decrypt":
                    payload   = json.loads(item["data"])
                    plaintext = decrypt_hybrid(payload, item["priv_key"])
                    self.result_queue.put({
                        "result_id": result_id,
                        "result":    plaintext,
                        "error":     None,
                    })
                else:
                    raise ValueError(f"Unknown operation: {op!r}")
            except Exception as exc:
                self.result_queue.put({
                    "result_id": result_id,
                    "result":    None,
                    "error":     str(exc),
                })