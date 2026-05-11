import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from secure_suite.key_manager import KeyManager
from secure_suite.exceptions import (
    KeystoreError,
    KeyNotFoundError,
    KeyAliasExistsError,
)

import tempfile

with tempfile.TemporaryDirectory() as tmpdir:
    ks_path = os.path.join(tmpdir, "test.keystore")
    km = KeyManager(ks_path, password="TestPassword123!")

    # --- generation ---
    aes_key  = km.generate_aes_key("aes-main")
    hmac_key = km.generate_hmac_key("hmac-main")
    sess_key = km.generate_session_secret("session-main")
    priv_pem, pub_pem = km.generate_rsa_keypair("rsa-main")
    print("[OK] All keys generated")
    print("     aliases:", km.list_keys())

    # --- load back ---
    assert km.load_key("aes-main")  == aes_key
    assert km.load_key("hmac-main") == hmac_key
    print("[OK] load_key works")

    # --- RSA objects ---
    priv = km.load_rsa_private_key("rsa-main")
    pub  = km.load_rsa_public_key("rsa-main.pub")
    assert priv.size_in_bits() == 2048
    print("[OK] RSA keys loaded as objects")

    # --- persist to disk ---
    km2 = KeyManager(ks_path, password="TestPassword123!")
    assert km2.load_key("aes-main") == aes_key
    print("[OK] Keys survived save/load")

    # --- wrong password ---
    try:
        KeyManager(ks_path, password="WrongPassword!")
        print("[FAIL] should have raised KeystoreError")
    except KeystoreError:
        print("[OK] Wrong password rejected")

    # --- duplicate alias ---
    try:
        km.generate_aes_key("aes-main")
        print("[FAIL] should have raised KeyAliasExistsError")
    except KeyAliasExistsError:
        print("[OK] Duplicate alias rejected")

    # --- missing alias ---
    try:
        km.load_key("doesnt-exist")
        print("[FAIL] should have raised KeyNotFoundError")
    except KeyNotFoundError:
        print("[OK] Missing alias rejected")

    # --- delete ---
    km.delete_key("hmac-main")
    assert "hmac-main" not in km.list_keys()
    print("[OK] delete_key works")

    # --- distribution ---
    bundle    = km.distribute_key("aes-main", pub)
    recovered = KeyManager.receive_key(bundle, priv)
    assert recovered == aes_key
    print("[OK] Key distribution round-trip works")

    print("\nAll tests passed.")