"""
key_manager.py
==============
Key Management Module for the Secure Communication Suite.

This module is the single responsible place for:
  - Generating all cryptographic keys used by the suite
  - Saving keys securely to disk (encrypted keystore)
  - Loading keys back when other modules need them
  - Distributing keys securely to other parties

Other modules (block_cipher, public_key, hashing, authenticator)
do NOT generate their own keys -- they receive keys from here.

How the keystore works:
  - All keys are stored in a single encrypted file on disk
  - The file is protected by a master password (never stored)
  - Master password -> PBKDF2 -> AES-256-GCM key -> encrypts the file
  - We use AES-GCM because it detects tampering (wrong password = clear error)

On-disk format:
  [ salt (32 bytes) | nonce (16 bytes) | tag (16 bytes) | ciphertext ]
"""

import os
import json
import base64
import hashlib
import secrets

from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .public_key import encrypt_hybrid, decrypt_hybrid

from .exceptions import (
    KeystoreError,
    KeyNotFoundError,
    KeyAliasExistsError,
    KeyDistributionError,
)


# -------------------------------------------------------
# constants
# -------------------------------------------------------

PBKDF2_ITERATIONS = 600_000   # NIST SP 800-132 recommendation
SALT_SIZE         = 32        # bytes
NONCE_SIZE        = 16        # bytes
TAG_SIZE          = 16        # bytes
RSA_KEY_SIZE      = 2048      # bits


# -------------------------------------------------------
# helper functions
# -------------------------------------------------------

def _derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 32-byte AES master key from the password using PBKDF2-HMAC-SHA256.
    The salt makes sure two identical passwords produce different keys.
    """
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=32,
    )


def _encrypt(master_key: bytes, plaintext: bytes) -> bytes:
    """
    Encrypt plaintext using AES-256-GCM.
    Returns nonce + tag + ciphertext all concatenated.

    Why GCM and not CBC?
    GCM is authenticated encryption -- if the password is wrong or the file
    is tampered with, decryption raises an explicit error instead of
    silently returning garbage bytes.
    """
    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(master_key)
    ct_with_tag = aesgcm.encrypt(nonce, plaintext, None)
    # AESGCM appends the 16-byte tag at the end, so we split it off
    ciphertext = ct_with_tag[:-TAG_SIZE]
    tag        = ct_with_tag[-TAG_SIZE:]
    return nonce + tag + ciphertext


def _decrypt(master_key: bytes, blob: bytes) -> bytes:
    """
    Decrypt a blob produced by _encrypt().
    Raises KeystoreError if the password is wrong or the file was tampered with.
    """
    nonce      = blob[:NONCE_SIZE]
    tag        = blob[NONCE_SIZE : NONCE_SIZE + TAG_SIZE]
    ciphertext = blob[NONCE_SIZE + TAG_SIZE :]
    aesgcm = AESGCM(master_key)
    try:
        return aesgcm.decrypt(nonce, ciphertext + tag, None)
    except Exception:
        raise KeystoreError(
            "Could not decrypt keystore -- wrong password or corrupted file."
        )


# -------------------------------------------------------
# KeyManager class
# -------------------------------------------------------

class KeyManager:
    """
    Central key manager for the Secure Communication Suite.

    Generates, stores, and loads all cryptographic keys used by the suite.
    Other modules should never generate their own keys -- they ask the
    key manager for them.

    Usage example:
        km = KeyManager("keys.store", "my-master-password")

        # generate and save keys
        aes_key  = km.generate_aes_key("chat-key")
        hmac_key = km.generate_hmac_key("hmac-key")

        # other modules load them by alias
        aes_key  = km.load_key("chat-key")
        hmac_key = km.load_key("hmac-key")
    """

    def __init__(self, keystore_path: str, password: str):
        self._path     = keystore_path
        self._password = password
        self._keys     = {}   # { alias -> base64-encoded key bytes }

        if os.path.exists(keystore_path):
            self._load()
        # if no file exists yet, _keys stays empty and gets
        # written to disk on the first generate/store call


    # -------------------------------------------------------
    # key generation -- all key types live here
    # -------------------------------------------------------

    def generate_aes_key(self, alias: str) -> bytes:
        """
        Generate a random AES-256 key (32 bytes), save it, and return it.

        The returned key can be passed directly to block_cipher.py:
            cipher = AESCipher(km.load_key("chat-key"))
        """
        self._check_alias_free(alias)
        key = os.urandom(32)
        self._store_raw(alias, key)
        return key

    def generate_hmac_key(self, alias: str) -> bytes:
        """
        Generate a random 32-byte HMAC secret, save it, and return it.

        The returned key can be passed to hashing.py:
            auth = MessageAuthenticator(km.load_key("hmac-key"))
        """
        self._check_alias_free(alias)
        key = secrets.token_bytes(32)
        self._store_raw(alias, key)
        return key

    def generate_session_secret(self, alias: str) -> bytes:
        """
        Generate a random 32-byte session token secret, save it, and return it.

        The returned key can be passed to authenticator.py:
            session_mgr = SessionTokenManager(km.load_key("session-secret"))
        """
        self._check_alias_free(alias)
        key = secrets.token_bytes(32)
        self._store_raw(alias, key)
        return key

    def generate_rsa_keypair(self, alias: str) -> tuple[bytes, bytes]:
        """
        Generate an RSA-2048 keypair, save both halves, and return them as PEM bytes.

        Private key is stored under <alias>
        Public key is stored under <alias>.pub

        The returned PEM bytes can be passed to public_key.py:
            priv = RSA.import_key(km.load_key("rsa-key"))
            pub  = RSA.import_key(km.load_key("rsa-key.pub"))
        """
        priv_alias = alias
        pub_alias  = alias + ".pub"

        if priv_alias in self._keys or pub_alias in self._keys:
            raise KeyAliasExistsError(f"RSA keypair '{alias}' already exists.")

        # generate the keypair using pycryptodome
        rsa_key     = RSA.generate(RSA_KEY_SIZE)
        private_pem = rsa_key.export_key(format="PEM")
        public_pem  = rsa_key.publickey().export_key(format="PEM")

        self._store_raw(priv_alias, private_pem)
        self._store_raw(pub_alias,  public_pem)
        return private_pem, public_pem


    # -------------------------------------------------------
    # loading keys -- called by other modules
    # -------------------------------------------------------

    def load_key(self, alias: str) -> bytes:
        """
        Load and return raw key bytes by alias.

        For AES / HMAC / SESSION keys: returns the raw bytes directly.
        For RSA keys: returns PEM bytes -- import with RSA.import_key().
        """
        if alias not in self._keys:
            raise KeyNotFoundError(
                f"Key '{alias}' not found. Available keys: {self.list_keys()}"
            )
        return base64.b64decode(self._keys[alias])

    def load_rsa_private_key(self, alias: str) -> RSA.RsaKey:
        """
        Load an RSA private key and return a ready-to-use pycryptodome key object.
        Shortcut so callers don't have to manually call RSA.import_key().
        """
        return RSA.import_key(self.load_key(alias))

    def load_rsa_public_key(self, alias: str) -> RSA.RsaKey:
        """
        Load an RSA public key and return a ready-to-use pycryptodome key object.
        """
        return RSA.import_key(self.load_key(alias))


    # -------------------------------------------------------
    # storing external keys
    # -------------------------------------------------------

    def store_key(self, alias: str, key_bytes: bytes) -> None:
        """
        Save externally-provided key bytes under an alias.

        Use this when a key arrives from outside the suite,
        for example a certificate issued by an external CA.
        """
        self._check_alias_free(alias)
        self._store_raw(alias, key_bytes)

    def list_keys(self) -> list[str]:
        """Return a sorted list of all stored key aliases."""
        return sorted(self._keys.keys())

    def delete_key(self, alias: str) -> None:
        """Permanently delete a key from the keystore."""
        if alias not in self._keys:
            raise KeyNotFoundError(f"Key '{alias}' not found.")
        del self._keys[alias]
        self._save()


    # -------------------------------------------------------
    # key distribution (digital envelope pattern)
    # -------------------------------------------------------

    def distribute_key(self, alias: str, recipient_public_key) -> str:
        """
        Securely package a stored key for sending to another party.

        Uses the hybrid encryption from public_key.py:
          1. The key bytes are encrypted with a fresh AES key
          2. That AES key is encrypted with the recipient's RSA public key
          3. Both are bundled into a JSON string for transmission

        The recipient calls receive_key() with their RSA private key to unpack it.
        """
        try:
            key_bytes = self.load_key(alias)
            payload   = encrypt_hybrid(key_bytes, recipient_public_key)
            return json.dumps(payload)
        except Exception as exc:
            raise KeyDistributionError(
                f"Failed to package key '{alias}' for distribution: {exc}"
            ) from exc

    @staticmethod
    def receive_key(bundle_json: str, recipient_private_key) -> bytes:
        """
        Unpack a key bundle produced by distribute_key().
        Returns the original raw key bytes.
        """
        try:
            payload = json.loads(bundle_json)
            return decrypt_hybrid(payload, recipient_private_key)
        except Exception as exc:
            raise KeyDistributionError(
                f"Failed to unpack received key bundle: {exc}"
            ) from exc


    # -------------------------------------------------------
    # internal helpers
    # -------------------------------------------------------

    def _check_alias_free(self, alias: str) -> None:
        """Raise KeyAliasExistsError if the alias is already taken."""
        if alias in self._keys:
            raise KeyAliasExistsError(
                f"A key with alias '{alias}' already exists. "
                "Use delete_key() first if you want to replace it."
            )

    def _store_raw(self, alias: str, key_bytes: bytes) -> None:
        """Base64-encode key bytes, add to the in-memory dict, and save."""
        self._keys[alias] = base64.b64encode(key_bytes).decode()
        self._save()

    def _save(self) -> None:
        """Encrypt the in-memory keys dict and write it to disk."""
        json_bytes = json.dumps(self._keys).encode("utf-8")

        # fresh salt every save so each file write looks different on disk
        salt       = os.urandom(SALT_SIZE)
        master_key = _derive_key(self._password, salt)

        encrypted_blob = _encrypt(master_key, json_bytes)

        # on-disk layout: salt | nonce | tag | ciphertext
        with open(self._path, "wb") as f:
            f.write(salt + encrypted_blob)

    def _load(self) -> None:
        """Read the keystore file from disk, decrypt it, and populate self._keys."""
        with open(self._path, "rb") as f:
            raw = f.read()

        min_size = SALT_SIZE + NONCE_SIZE + TAG_SIZE
        if len(raw) < min_size:
            raise KeystoreError(
                "Keystore file is too short -- it may be corrupted."
            )

        salt           = raw[:SALT_SIZE]
        encrypted_blob = raw[SALT_SIZE:]
        master_key     = _derive_key(self._password, salt)

        # raises KeystoreError on wrong password or tampered file
        json_bytes = _decrypt(master_key, encrypted_blob)

        try:
            self._keys = json.loads(json_bytes.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise KeystoreError(f"Keystore file is corrupted: {exc}") from exc

