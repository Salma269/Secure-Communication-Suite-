import unittest
import tempfile
import os


from secure_suite.hashing import (
    DataHasher,
    MessageAuthenticator,
    IntegrityGuard,
    HashingError,
    _to_bytes
)


# TESTS FOR DataHasher
class TestDataHasher(unittest.TestCase):

    def setUp(self):
        self.hasher = DataHasher()

    # Test SHA256 hashing
    def test_hash_data(self):

        digest = self.hasher.hash_data("hello")

        self.assertEqual(len(digest), 64)
        self.assertIsInstance(digest, str)

    # Same data => same hash
    def test_same_hash(self):

        h1 = self.hasher.hash_data("sara")
        h2 = self.hasher.hash_data("sara")

        self.assertEqual(h1, h2)

    # Different data => different hash
    def test_different_hash(self):

        h1 = self.hasher.hash_data("hello")
        h2 = self.hasher.hash_data("hello!")

        self.assertNotEqual(h1, h2)

    # Verify valid data
    def test_verify_hash_valid(self):

        digest = self.hasher.hash_data("secure")

        self.assertTrue(
            self.hasher.verify_hash("secure", digest)
        )

    # Verify modified data
    def test_verify_hash_invalid(self):

        digest = self.hasher.hash_data("secure")

        self.assertFalse(
            self.hasher.verify_hash("hacked", digest)
        )

    # Unsupported type
    def test_invalid_type(self):

        with self.assertRaises(HashingError):
            self.hasher.hash_data(123)

    # File hashing
    def test_hash_file(self):

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"Hello File")
            path = tmp.name

        try:
            digest = self.hasher.hash_file(path)

            self.assertEqual(len(digest), 64)

        finally:
            os.remove(path)

    # Missing file
    def test_missing_file(self):

        with self.assertRaises(HashingError):
            self.hasher.hash_file("fake.txt")


# TESTS FOR MessageAuthenticator
class TestMessageAuthenticator(unittest.TestCase):

    def setUp(self):
        self.auth = MessageAuthenticator("sara")

    # Generate HMAC signature
    def test_hmac_sign(self):

        sig = self.auth.hmac_sign("message")

        self.assertEqual(len(sig), 64)

    # Valid HMAC verification
    def test_hmac_verify_valid(self):

        sig = self.auth.hmac_sign("message")

        self.assertTrue(
            self.auth.hmac_verify("message", sig)
        )

    # Modified message
    def test_hmac_verify_invalid(self):

        sig = self.auth.hmac_sign("message")

        self.assertFalse(
            self.auth.hmac_verify("fake", sig)
        )

    # Wrong secret key
    def test_wrong_key(self):

        sig = self.auth.hmac_sign("message")

        fake_auth = MessageAuthenticator("wrong_key")

        self.assertFalse(
            fake_auth.hmac_verify("message", sig)
        )

    # Same message + same key => same signature
    def test_same_signature(self):

        s1 = self.auth.hmac_sign("abc")
        s2 = self.auth.hmac_sign("abc")

        self.assertEqual(s1, s2)



# TESTS FOR IntegrityGuard
class TestIntegrityGuard(unittest.TestCase):

    def setUp(self):
        self.guard = IntegrityGuard()

    # Create bundle
    def test_create_bundle(self):

        bundle = self.guard.create_bundle("transfer")

        self.assertIn("data_hex", bundle)
        self.assertIn("sha256", bundle)
        self.assertIn("timestamp", bundle)

    # Valid bundle
    def test_verify_bundle_valid(self):

        bundle = self.guard.create_bundle("secure message")

        self.assertTrue(
            self.guard.verify_bundle(bundle)
        )

    # Tampered data
    def test_verify_bundle_tampered(self):

        bundle = self.guard.create_bundle("secure message")

        bundle["data_hex"] = _to_bytes(
            "hacked"
        ).hex()

        self.assertFalse(
            self.guard.verify_bundle(bundle)
        )

    # Fake hash
    def test_fake_hash(self):

        bundle = self.guard.create_bundle("hello")

        bundle["sha256"] = "0" * 64

        self.assertFalse(
            self.guard.verify_bundle(bundle)
        )

    # Empty message
    def test_empty_message(self):

        bundle = self.guard.create_bundle("")

        self.assertTrue(
            self.guard.verify_bundle(bundle)
        )


# RUN TESTS
if __name__ == "__main__":

    unittest.main(verbosity=2)
