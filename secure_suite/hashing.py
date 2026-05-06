
"""
3 Classes:
  - DataHasher        : hash data/files and verify them
  - MessageAuthenticator : sign and verify using HMAC
  - IntegrityGuard    : bundle data with its hash and verify later
"""

import os
import hmac
import hashlib
from datetime import datetime, timezone


# Exception 
class HashingError(Exception):
    pass


# Helper
def _to_bytes(data) -> bytes:
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    raise HashingError(f"Unsupported data type: {type(data)}")

# class 1
class DataHasher:

    def hash_data(self, data) -> str:
        return hashlib.sha256(_to_bytes(data)).hexdigest()

  
    def hash_file(self, filepath: str) -> str:
        if not os.path.exists(filepath):
            raise HashingError(f"File not found: {filepath}")
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

  
    def verify_hash(self, data, expected_hex: str) -> bool:
    
        computed = self.hash_data(data)
        return hmac.compare_digest(computed, expected_hex.lower())

# class 2
class MessageAuthenticator:
    def __init__(self, secret_key):
        self.secret_key = _to_bytes(secret_key)

    def hmac_sign(self, data) -> str:
        mac = hmac.new(self.secret_key, _to_bytes(data), hashlib.sha256)
        return mac.hexdigest()

    def hmac_verify(self, data, expected_hex: str) -> bool:
        computed = self.hmac_sign(data)
        return hmac.compare_digest(computed, expected_hex.lower())


# class 3
class IntegrityGuard:

    def __init__(self):
        self._hasher = DataHasher()

  
    def create_bundle(self, data) -> dict:
        raw = _to_bytes(data)
        return {
            "data_hex":  raw.hex(),
            "sha256":    self._hasher.hash_data(raw),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

  
    def verify_bundle(self, bundle: dict) -> bool:
        raw = bytes.fromhex(bundle["data_hex"])
        return self._hasher.verify_hash(raw, bundle["sha256"])


#  Demo 
if __name__ == "__main__":

    print("=== CLASS 1: DataHasher ===")
    hasher = DataHasher()
    digest = hasher.hash_data("Hello, I am sara")
    print(f"Hash    : {digest}")
    print(f"Valid   : {hasher.verify_hash('Hello, I am sara', digest)}")
    print(f"Tampered: {hasher.verify_hash('Hello, I am sara!!', digest)}")

    # print("\n=== CLASS 2: MessageAuthenticator ===")
    # auth = MessageAuthenticator("sara")
    # sig = auth.hmac_sign("token_payload")
    # print(f"HMAC Signature : {sig}")
    # print(f"Valid          : {auth.hmac_verify('token_payload', sig)}")
    # print(f"Wrong key      : {MessageAuthenticator('wrong_key').hmac_verify('token_payload', sig)}")

    print("\n=== CLASS 3: IntegrityGuard ===")
    guard = IntegrityGuard()
    bundle = guard.create_bundle("Transfering messsage")
    print(f"Bundle hash : {bundle['sha256'][:32]}...")
    print(f"Valid       : {guard.verify_bundle(bundle)}")
    bundle["data_hex"] = _to_bytes("message transfered").hex()
    print(f"Tampered    : {guard.verify_bundle(bundle)}")
