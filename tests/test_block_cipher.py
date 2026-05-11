"""
test_block_cipher.py
====================
Unit tests for the Block Cipher Module (block_cipher.py).

Run with:
    python -m pytest test_block_cipher.py -v
or:
    python -m unittest test_block_cipher.py -v
"""

import os
import unittest

from block_cipher import AESCipher, AES_KEY_SIZE
from exceptions import (
    InvalidKeyLengthError,
    DecryptionError,
    InvalidCiphertextError,
)

# -------------------------------------------------------
# helper
# -------------------------------------------------------

def make_key(size: int = 32) -> bytes:
    """Return a random key of the given size."""
    return os.urandom(size)


# -------------------------------------------------------
# Test Classes
# -------------------------------------------------------

class TestAESCipherInit(unittest.TestCase):
    """Tests for AESCipher.__init__() -- key validation."""

    def test_valid_32_byte_key(self):
        """A 32-byte key should create the cipher without error."""
        cipher = AESCipher(make_key(32))
        self.assertIsInstance(cipher, AESCipher)

    def test_key_too_short_raises(self):
        """A 16-byte key (AES-128) should raise InvalidKeyLengthError."""
        with self.assertRaises(InvalidKeyLengthError):
            AESCipher(make_key(16))

    def test_key_too_long_raises(self):
        """A 64-byte key should raise InvalidKeyLengthError."""
        with self.assertRaises(InvalidKeyLengthError):
            AESCipher(make_key(64))

    def test_empty_key_raises(self):
        """An empty key should raise InvalidKeyLengthError."""
        with self.assertRaises(InvalidKeyLengthError):
            AESCipher(b"")

    def test_one_byte_key_raises(self):
        """A 1-byte key should raise InvalidKeyLengthError."""
        with self.assertRaises(InvalidKeyLengthError):
            AESCipher(b"x")


class TestEncryptDecrypt(unittest.TestCase):
    """Happy-path tests: encrypt then decrypt should return the original."""

    def setUp(self):
        """Create a fresh cipher for every test."""
        self.key    = make_key()
        self.cipher = AESCipher(self.key)

    def test_basic_roundtrip(self):
        """Encrypt then decrypt a simple message."""
        msg = b"Hello, world!"
        self.assertEqual(self.cipher.decrypt(self.cipher.encrypt(msg)), msg)

    def test_empty_message(self):
        """Encrypting and decrypting empty bytes should work."""
        msg = b""
        self.assertEqual(self.cipher.decrypt(self.cipher.encrypt(msg)), msg)

    def test_exactly_one_block(self):
        """Message that is exactly 16 bytes (one AES block)."""
        msg = b"A" * 16
        self.assertEqual(self.cipher.decrypt(self.cipher.encrypt(msg)), msg)

    def test_exactly_two_blocks(self):
        """Message that is exactly 32 bytes (two AES blocks)."""
        msg = b"B" * 32
        self.assertEqual(self.cipher.decrypt(self.cipher.encrypt(msg)), msg)

    def test_long_message(self):
        """A long message (10 000 bytes) should roundtrip correctly."""
        msg = os.urandom(10_000)
        self.assertEqual(self.cipher.decrypt(self.cipher.encrypt(msg)), msg)

    def test_binary_data(self):
        """Random binary data (not valid UTF-8) should roundtrip."""
        msg = bytes(range(256))
        self.assertEqual(self.cipher.decrypt(self.cipher.encrypt(msg)), msg)

    def test_repeated_encryptions_differ(self):
        """Encrypting the same message twice must produce different blobs (random IV)."""
        msg   = b"Same message"
        blob1 = self.cipher.encrypt(msg)
        blob2 = self.cipher.encrypt(msg)
        self.assertNotEqual(blob1, blob2, "Two encryptions of the same message must differ!")

    def test_iv_is_different_each_time(self):
        """The first 16 bytes (IV) should be different across two encryptions."""
        msg = b"IV check"
        iv1 = self.cipher.encrypt(msg)[:16]
        iv2 = self.cipher.encrypt(msg)[:16]
        self.assertNotEqual(iv1, iv2)

    def test_output_starts_with_16_byte_iv(self):
        """Encrypted blob must be at least 32 bytes (16 IV + 16 ciphertext)."""
        blob = self.cipher.encrypt(b"test")
        self.assertGreaterEqual(len(blob), 32)


class TestEncryptDecryptText(unittest.TestCase):
    """Tests for the string convenience wrappers."""

    def setUp(self):
        self.cipher = AESCipher(make_key())

    def test_english_text(self):
        """Plain English string roundtrip."""
        msg = "Hello from the block cipher!"
        self.assertEqual(self.cipher.decrypt_text(self.cipher.encrypt_text(msg)), msg)

    def test_arabic_text(self):
        """Arabic Unicode string should roundtrip correctly."""
        msg = "مرحبا بالعالم"
        self.assertEqual(self.cipher.decrypt_text(self.cipher.encrypt_text(msg)), msg)

    def test_mixed_unicode(self):
        """Mixed Unicode (emoji + Arabic + English) should roundtrip."""
        msg = "Hello 🔐 مرحبا 安全"
        self.assertEqual(self.cipher.decrypt_text(self.cipher.encrypt_text(msg)), msg)

    def test_long_text(self):
        """A long repeated string should roundtrip."""
        msg = "Secure Communication Suite! " * 500
        self.assertEqual(self.cipher.decrypt_text(self.cipher.encrypt_text(msg)), msg)


class TestDecryptErrorCases(unittest.TestCase):
    """Tests for error conditions during decryption."""

    def setUp(self):
        self.key    = make_key()
        self.cipher = AESCipher(self.key)

    def test_wrong_key_raises_decryption_error(self):
        """Decrypting with a different key should raise DecryptionError."""
        blob        = self.cipher.encrypt(b"Secret")
        wrong_cipher = AESCipher(make_key())          # different random key
        with self.assertRaises(DecryptionError):
            wrong_cipher.decrypt(blob)

    def test_blob_too_short_raises(self):
        """A blob shorter than 32 bytes should raise InvalidCiphertextError."""
        with self.assertRaises(InvalidCiphertextError):
            self.cipher.decrypt(b"tooshort")

    def test_empty_blob_raises(self):
        """An empty blob should raise InvalidCiphertextError."""
        with self.assertRaises(InvalidCiphertextError):
            self.cipher.decrypt(b"")

    def test_exactly_16_bytes_raises(self):
        """A 16-byte blob has only IV, no ciphertext -- should raise InvalidCiphertextError."""
        with self.assertRaises(InvalidCiphertextError):
            self.cipher.decrypt(os.urandom(16))

    def test_corrupted_ciphertext_raises(self):
        """Flipping a byte in the ciphertext should raise DecryptionError."""
        blob      = bytearray(self.cipher.encrypt(b"Tamper me"))
        blob[-1] ^= 0xFF                               # flip last byte
        with self.assertRaises(DecryptionError):
            self.cipher.decrypt(bytes(blob))

    def test_corrupted_iv_gives_wrong_plaintext_or_error(self):
        """
        Flipping a byte in the IV corrupts the first block of plaintext.
        Either a DecryptionError (bad padding) or wrong plaintext -- never the original.
        """
        msg  = b"IV corruption test!!"
        blob = bytearray(self.cipher.encrypt(msg))
        blob[0] ^= 0xFF                                # flip first byte of IV
        try:
            result = self.cipher.decrypt(bytes(blob))
            self.assertNotEqual(result, msg)           # must NOT equal the original
        except DecryptionError:
            pass                                       # also acceptable


class TestKeyIsolation(unittest.TestCase):
    """Make sure two ciphers with different keys cannot decrypt each other's data."""

    def test_different_keys_cannot_cross_decrypt(self):
        """Data encrypted by cipher A must not be decryptable by cipher B."""
        cipher_a = AESCipher(make_key())
        cipher_b = AESCipher(make_key())
        blob = cipher_a.encrypt(b"Private message")
        with self.assertRaises(DecryptionError):
            cipher_b.decrypt(blob)

    def test_same_key_bytes_can_decrypt(self):
        """Two AESCipher instances sharing the same key bytes should interoperate."""
        key      = make_key()
        cipher1  = AESCipher(key)
        cipher2  = AESCipher(key)           # different object, same key
        msg      = b"Shared key test"
        self.assertEqual(cipher2.decrypt(cipher1.encrypt(msg)), msg)


# -------------------------------------------------------
# entry point
# -------------------------------------------------------

if __name__ == "__main__":
    unittest.main(verbosity=2)
