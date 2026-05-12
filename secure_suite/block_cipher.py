"""
block_cipher.py
===============
Block Cipher Module for the Secure Communication Suite.

This module is responsible for symmetric encryption and decryption using
AES-256 in CBC (Cipher Block Chaining) mode.

How it works:
  - AES requires a fixed-size key: we enforce exactly 32 bytes (AES-256)
  - CBC mode requires a random IV (Initialization Vector) for each encryption
  - The IV is prepended to the ciphertext so the receiver can decrypt it
  - Plaintext is padded to a multiple of 16 bytes before encryption (PKCS#7)
  - Padding is removed automatically after decryption

On-wire format (what encrypt() returns):
  [ IV (16 bytes) | ciphertext (padded, variable length) ]

Usage example (with KeyManager):
    from secure_suite.key_manager import KeyManager
    from secure_suite.block_cipher import AESCipher

    km     = KeyManager("keys.store", "my-master-password")
    key    = km.generate_aes_key("chat-key")          # 32 random bytes
    cipher = AESCipher(key)

    blob      = cipher.encrypt(b"Hello, world!")       # IV + ciphertext
    plaintext = cipher.decrypt(blob)                   # b"Hello, world!"

Why CBC and not ECB?
    ECB (Electronic Codebook) encrypts each block independently, so identical
    plaintext blocks produce identical ciphertext blocks -- patterns leak.
    CBC XORs each block with the previous ciphertext block, hiding patterns.
    The random IV ensures two encryptions of the same message look different.
"""

import os

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

from .exceptions import (
    InvalidKeyLengthError,
    DecryptionError,
    InvalidCiphertextError,
)

# -------------------------------------------------------
# constants
# -------------------------------------------------------

AES_KEY_SIZE  = 32   # bytes -- AES-256
AES_BLOCK_SIZE = 16  # bytes -- AES always operates on 16-byte blocks
IV_SIZE        = 16  # bytes -- CBC initialization vector (same as block size)


# -------------------------------------------------------
# AESCipher class
# -------------------------------------------------------

class AESCipher:
    """
    AES-256-CBC symmetric cipher.

    Encrypts and decrypts arbitrary-length byte strings.
    The key must be exactly 32 bytes (256 bits); use KeyManager to generate one.

    Thread-safety note:
        Each call to encrypt() / decrypt() creates a fresh AES cipher object,
        so a single AESCipher instance can safely be used from multiple threads.
    """

    def __init__(self, key: bytes):
        """
        Initialise the cipher with a 32-byte AES key.

        Args:
            key: Raw key bytes, exactly 32 bytes long.
                 Obtain this from KeyManager.generate_aes_key() or
                 KeyManager.load_key().

        Raises:
            InvalidKeyLengthError: If the key is not exactly 32 bytes.
        """
        if len(key) != AES_KEY_SIZE:
            raise InvalidKeyLengthError(
                f"AES key must be exactly {AES_KEY_SIZE} bytes "
                f"({AES_KEY_SIZE * 8} bits), got {len(key)} bytes."
            )
        self._key = key

    # -------------------------------------------------------
    # public interface
    # -------------------------------------------------------

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encrypt plaintext and return IV + ciphertext.

        Steps:
          1. Generate a fresh random 16-byte IV.
          2. Pad the plaintext to a multiple of 16 bytes (PKCS#7).
          3. Encrypt with AES-256-CBC using the key and IV.
          4. Return IV prepended to the ciphertext.

        Args:
            plaintext: The raw bytes you want to encrypt.
                       Pass strings as plaintext.encode("utf-8").

        Returns:
            bytes: IV (16 bytes) + ciphertext (padded, variable length).
                   Store or transmit this blob; pass it to decrypt() to recover
                   the original plaintext.

        Example:
            blob = cipher.encrypt(b"Secret message")
        """
        iv     = os.urandom(IV_SIZE)
        aes    = AES.new(self._key, AES.MODE_CBC, iv)
        padded = pad(plaintext, AES_BLOCK_SIZE)         # PKCS#7 padding
        ciphertext = aes.encrypt(padded)
        return iv + ciphertext                          # prepend IV for decryption

    def decrypt(self, blob: bytes) -> bytes:
        """
        Decrypt a blob produced by encrypt() and return the original plaintext.

        Steps:
          1. Split the blob into IV (first 16 bytes) and ciphertext (the rest).
          2. Decrypt with AES-256-CBC using the stored key and extracted IV.
          3. Remove PKCS#7 padding and return the original plaintext.

        Args:
            blob: The bytes returned by a previous encrypt() call.
                  Must be at least 32 bytes (16-byte IV + at least one 16-byte block).

        Returns:
            bytes: The original plaintext bytes.

        Raises:
            InvalidCiphertextError: If the blob is too short to contain a valid
                                    IV and at least one ciphertext block.
            DecryptionError: If the padding is invalid (wrong key or corrupted data).

        Example:
            plaintext = cipher.decrypt(blob)   # b"Secret message"
        """
        # minimum valid size: IV (16) + one padded block (16) = 32 bytes
        min_size = IV_SIZE + AES_BLOCK_SIZE
        if len(blob) < min_size:
            raise InvalidCiphertextError(
                f"Ciphertext is too short ({len(blob)} bytes). "
                f"Expected at least {min_size} bytes (IV + one block)."
            )

        iv         = blob[:IV_SIZE]
        ciphertext = blob[IV_SIZE:]

        # ciphertext length must be a multiple of the block size
        if len(ciphertext) % AES_BLOCK_SIZE != 0:
            raise InvalidCiphertextError(
                "Ciphertext length is not a multiple of the AES block size (16). "
                "The data may be corrupted or truncated."
            )

        try:
            aes     = AES.new(self._key, AES.MODE_CBC, iv)
            padded  = aes.decrypt(ciphertext)
            return unpad(padded, AES_BLOCK_SIZE)        # remove PKCS#7 padding
        except (ValueError, KeyError) as exc:
            # ValueError is raised by unpad() when padding is invalid
            raise DecryptionError(
                "Decryption failed -- the key may be wrong or the data is corrupted."
            ) from exc

    # -------------------------------------------------------
    # convenience helpers
    # -------------------------------------------------------

    def encrypt_text(self, plaintext: str, encoding: str = "utf-8") -> bytes:
        """
        Convenience wrapper: encrypt a plain string instead of raw bytes.

        Args:
            plaintext: The string to encrypt.
            encoding:  Character encoding to use (default: UTF-8).

        Returns:
            bytes: IV + ciphertext blob (same format as encrypt()).

        Example:
            blob = cipher.encrypt_text("Hello!")
        """
        return self.encrypt(plaintext.encode(encoding))

    def decrypt_text(self, blob: bytes, encoding: str = "utf-8") -> str:
        """
        Convenience wrapper: decrypt and decode the result as a string.

        Args:
            blob:     The bytes returned by encrypt() or encrypt_text().
            encoding: Character encoding to use when decoding (default: UTF-8).

        Returns:
            str: The original plaintext string.

        Example:
            message = cipher.decrypt_text(blob)   # "Hello!"
        """
        return self.decrypt(blob).decode(encoding)
