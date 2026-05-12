"""
test_integration.py
===================
Integration Test Suite for the Secure Communication Suite.

This file tests all six project user stories end-to-end, exercising every
module together as they would be used in a real secure communication scenario.

User Stories Covered:
  US1 - Block Cipher:      Encrypt / decrypt messages using AES-256-CBC.
  US2 - Public Key:        Share keys and messages using RSA hybrid encryption.
  US3 - Hashing:           Verify message integrity using SHA-256 and HMAC.
  US4 - Key Management:    Generate, store, and distribute keys securely.
  US5 - Authentication:    Register, login, and verify users via session tokens.
  US6 - Internet Services: Full secure channel, email, and HTTP client workflow.
"""

import os
import json
import socket
import threading
import unittest

from secure_suite.block_cipher import AESCipher
from secure_suite.public_key import (
    generate_rsa_keypair,
    encrypt_hybrid,
    decrypt_hybrid,
    sign_message,
    verify_signature,
    create_signed_envelope,
    open_signed_envelope,
)
from secure_suite.hashing import DataHasher, MessageAuthenticator, IntegrityGuard
from secure_suite.key_manager import KeyManager
from secure_suite.authenticator import (
    PasswordAuthenticator,
    SessionTokenManager,
    CertificateAuthenticator,
)
from secure_suite.internet_services import (
    SecureCommunicationSuite,
    SecureChannel,
    SecureEmailService,
    SecureHTTPClient,
)
from secure_suite.exceptions import (
    SCSError,
    AuthenticationFailedError,
    KeyNotFoundError,
    InvalidKeyLengthError,
    DecryptionError,
)

# ── Test fixtures ─────────────────────────────────────────────────────────────

KEYSTORE_PATH = "integration_keys.enc"
USERS_DB_PATH = "integration_users.json"
MASTER_PASSWORD = "Integration@Test!2026"

ALICE_USERNAME = "alice_int"
ALICE_PASSWORD = "AliceSecure!2026"
BOB_USERNAME   = "bob_int"
BOB_PASSWORD   = "BobSecure!2026"

SAMPLE_MESSAGE = b"This is a confidential integration test message."
SAMPLE_TEXT    = "Integration test plaintext string."


# =============================================================================
# US1 — Block Cipher: symmetric encryption and decryption
# =============================================================================

class TestUS1_BlockCipher(unittest.TestCase):
    """User Story 1: Encrypt and decrypt messages using a block cipher (AES-256-CBC)."""

    def setUp(self):
        self.key = os.urandom(32)          # 256-bit random AES key
        self.cipher = AESCipher(self.key)

    def test_encrypt_produces_ciphertext(self):
        """Encryption should produce output that differs from the plaintext."""
        blob = self.cipher.encrypt(SAMPLE_MESSAGE)
        self.assertNotEqual(blob, SAMPLE_MESSAGE)
        # Blob = 16-byte IV + ciphertext (at least one block)
        self.assertGreater(len(blob), 16)

    def test_decrypt_recovers_original_plaintext(self):
        """Decryption of the encrypted blob must return the original plaintext."""
        blob = self.cipher.encrypt(SAMPLE_MESSAGE)
        plaintext = self.cipher.decrypt(blob)
        self.assertEqual(plaintext, SAMPLE_MESSAGE)

    def test_two_encryptions_produce_different_blobs(self):
        """Each encryption must use a fresh IV, so outputs must differ."""
        blob1 = self.cipher.encrypt(SAMPLE_MESSAGE)
        blob2 = self.cipher.encrypt(SAMPLE_MESSAGE)
        self.assertNotEqual(blob1, blob2)

    def test_string_helpers(self):
        """encrypt_text / decrypt_text convenience wrappers should work end-to-end."""
        blob = self.cipher.encrypt_text(SAMPLE_TEXT)
        result = self.cipher.decrypt_text(blob)
        self.assertEqual(result, SAMPLE_TEXT)

    def test_wrong_key_raises_decryption_error(self):
        """Decrypting with a wrong key must raise DecryptionError."""
        blob = self.cipher.encrypt(SAMPLE_MESSAGE)
        wrong_cipher = AESCipher(os.urandom(32))
        with self.assertRaises(DecryptionError):
            wrong_cipher.decrypt(blob)

    def test_invalid_key_length_raises_error(self):
        """AESCipher should reject keys that are not exactly 32 bytes."""
        with self.assertRaises(InvalidKeyLengthError):
            AESCipher(b"short_key")


# =============================================================================
# US2 — Public Key Cryptosystem: RSA hybrid encryption and digital signatures
# =============================================================================

class TestUS2_PublicKey(unittest.TestCase):
    """User Story 2: Share keys and messages securely using RSA hybrid encryption."""

    @classmethod
    def setUpClass(cls):
        cls.alice_priv, cls.alice_pub = generate_rsa_keypair(2048)
        cls.bob_priv,   cls.bob_pub   = generate_rsa_keypair(2048)

    def test_hybrid_encrypt_decrypt(self):
        """A message encrypted with Bob's public key should be decryptable only by Bob."""
        payload = encrypt_hybrid(SAMPLE_MESSAGE, self.bob_pub)
        recovered = decrypt_hybrid(payload, self.bob_priv)
        self.assertEqual(recovered, SAMPLE_MESSAGE)

    def test_hybrid_payload_is_json_serialisable(self):
        """The hybrid payload must be JSON-serialisable for network transport."""
        payload = encrypt_hybrid(SAMPLE_MESSAGE, self.bob_pub)
        serialised = json.dumps(payload)
        self.assertIsInstance(serialised, str)

    def test_sign_and_verify(self):
        """Alice's signature must verify correctly with Alice's public key."""
        signature = sign_message(SAMPLE_MESSAGE, self.alice_priv)
        self.assertTrue(verify_signature(SAMPLE_MESSAGE, signature, self.alice_pub))

    def test_tampered_message_fails_verification(self):
        """A modified message must not pass signature verification."""
        signature = sign_message(SAMPLE_MESSAGE, self.alice_priv)
        tampered = SAMPLE_MESSAGE + b"TAMPERED"
        self.assertFalse(verify_signature(tampered, signature, self.alice_pub))

    def test_wrong_key_fails_verification(self):
        """A signature created with Alice's key must not verify with Bob's key."""
        signature = sign_message(SAMPLE_MESSAGE, self.alice_priv)
        self.assertFalse(verify_signature(SAMPLE_MESSAGE, signature, self.bob_pub))

    def test_signed_envelope_full_flow(self):
        """Full signed-envelope round-trip: create -> open."""
        envelope = create_signed_envelope(SAMPLE_MESSAGE, self.alice_priv, self.bob_pub)
        recovered = open_signed_envelope(envelope, self.bob_priv, self.alice_pub)
        self.assertEqual(recovered, SAMPLE_MESSAGE)

    def test_tampered_envelope_raises(self):
        """Tampering with an envelope must cause open_signed_envelope to raise."""
        envelope = create_signed_envelope(SAMPLE_MESSAGE, self.alice_priv, self.bob_pub)
        payload = json.loads(envelope)
        # Corrupt the ciphertext — this will break the AES-EAX authentication tag
        original = payload["ciphertext"]
        payload["ciphertext"] = original[:-4] + ("AAAA" if not original.endswith("AAAA") else "BBBB")
        corrupted = json.dumps(payload)
        with self.assertRaises(Exception):
            open_signed_envelope(corrupted, self.bob_priv, self.alice_pub)


# =============================================================================
# US3 — Hashing: SHA-256 digests and HMAC integrity verification
# =============================================================================

class TestUS3_Hashing(unittest.TestCase):
    """User Story 3: Verify message integrity using hashing functions."""

    def setUp(self):
        self.hasher = DataHasher()
        self.secret = os.urandom(32)
        self.auth = MessageAuthenticator(self.secret)
        self.guard = IntegrityGuard()

    def test_sha256_hash_consistency(self):
        """The same data should always produce the same SHA-256 digest."""
        digest1 = self.hasher.hash_data(SAMPLE_MESSAGE)
        digest2 = self.hasher.hash_data(SAMPLE_MESSAGE)
        self.assertEqual(digest1, digest2)

    def test_hash_verify_passes_for_correct_data(self):
        """Verification should pass when comparing correct data against its digest."""
        digest = self.hasher.hash_data(SAMPLE_MESSAGE)
        self.assertTrue(self.hasher.verify_hash(SAMPLE_MESSAGE, digest))

    def test_hash_verify_fails_for_tampered_data(self):
        """Verification must fail if the data has been modified."""
        digest = self.hasher.hash_data(SAMPLE_MESSAGE)
        self.assertFalse(self.hasher.verify_hash(b"tampered!", digest))

    def test_hmac_sign_and_verify(self):
        """HMAC tag for the correct data+key pair must verify successfully."""
        tag = self.auth.hmac_sign(SAMPLE_MESSAGE)
        self.assertTrue(self.auth.hmac_verify(SAMPLE_MESSAGE, tag))

    def test_hmac_different_key_fails(self):
        """An HMAC tag must not verify under a different secret key."""
        tag = self.auth.hmac_sign(SAMPLE_MESSAGE)
        other = MessageAuthenticator(os.urandom(32))
        self.assertFalse(other.hmac_verify(SAMPLE_MESSAGE, tag))

    def test_integrity_guard_bundle(self):
        """IntegrityGuard bundle creation and verification should work end-to-end."""
        bundle = self.guard.create_bundle(SAMPLE_MESSAGE)
        self.assertTrue(self.guard.verify_bundle(bundle))

    def test_integrity_guard_detects_tampering(self):
        """IntegrityGuard must detect when bundle data has been altered."""
        bundle = self.guard.create_bundle(SAMPLE_MESSAGE)
        bundle["data_hex"] = b"tampered".hex()
        self.assertFalse(self.guard.verify_bundle(bundle))


# =============================================================================
# US4 — Key Management: generate, store, retrieve, and distribute keys
# =============================================================================

class TestUS4_KeyManagement(unittest.TestCase):
    """User Story 4: Manage cryptographic keys securely using KeyManager."""

    @classmethod
    def setUpClass(cls):
        cls.store_path = "us4_test_keys.enc"
        if os.path.exists(cls.store_path):
            os.remove(cls.store_path)
        cls.km = KeyManager(cls.store_path, "KeyMgrTestPass!99")

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.store_path):
            os.remove(cls.store_path)

    def test_generate_and_load_aes_key(self):
        """Generated AES key should be retrievable and exactly 32 bytes long."""
        key = self.km.generate_aes_key("aes-us4")
        loaded = self.km.load_key("aes-us4")
        self.assertEqual(key, loaded)
        self.assertEqual(len(key), 32)

    def test_generate_and_load_hmac_key(self):
        """Generated HMAC key should be retrievable and exactly 32 bytes long."""
        key = self.km.generate_hmac_key("hmac-us4")
        loaded = self.km.load_key("hmac-us4")
        self.assertEqual(key, loaded)
        self.assertEqual(len(key), 32)

    def test_generate_rsa_keypair(self):
        """Generated RSA keypair should be loadable as valid RSA key objects."""
        self.km.generate_rsa_keypair("rsa-us4")
        priv = self.km.load_rsa_private_key("rsa-us4")
        pub  = self.km.load_rsa_public_key("rsa-us4.pub")
        self.assertIsNotNone(priv)
        self.assertIsNotNone(pub)

    def test_key_persistence_across_instances(self):
        """Keys should survive creating a new KeyManager instance on the same file."""
        key = self.km.generate_aes_key("persist-us4")
        km2 = KeyManager(self.store_path, "KeyMgrTestPass!99")
        self.assertEqual(key, km2.load_key("persist-us4"))

    def test_distribute_and_receive_key(self):
        """Distributing a key should allow the recipient to recover the exact bytes."""
        target_key = self.km.generate_aes_key("dist-us4")
        _, recipient_pub = generate_rsa_keypair(2048)
        recipient_priv, recipient_pub = generate_rsa_keypair(2048)

        bundle_json = self.km.distribute_key("dist-us4", recipient_pub)
        recovered   = KeyManager.receive_key(bundle_json, recipient_priv)
        self.assertEqual(target_key, recovered)

    def test_key_not_found_raises_error(self):
        """Loading a non-existent alias must raise KeyNotFoundError."""
        with self.assertRaises(KeyNotFoundError):
            self.km.load_key("non-existent-alias")

    def test_list_keys(self):
        """list_keys() should return a non-empty sorted list of aliases."""
        keys = self.km.list_keys()
        self.assertIsInstance(keys, list)
        self.assertGreater(len(keys), 0)


# =============================================================================
# US5 — Authentication: user registration, login, tokens, and certificates
# =============================================================================

class TestUS5_Authentication(unittest.TestCase):
    """User Story 5: Authenticate users securely using passwords and tokens."""

    @classmethod
    def setUpClass(cls):
        cls.db_path = "us5_test_users.json"
        if os.path.exists(cls.db_path):
            os.remove(cls.db_path)
        cls.pass_auth = PasswordAuthenticator(cls.db_path)
        cls.secret    = os.urandom(32)
        cls.tokens    = SessionTokenManager(cls.secret)
        cls.cert_auth = CertificateAuthenticator()

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.db_path):
            os.remove(cls.db_path)

    def test_register_and_authenticate(self):
        """A registered user must be able to authenticate with the correct password."""
        self.pass_auth.register("us5_user", "Strong!P@ss99")
        result = self.pass_auth.authenticate("us5_user", "Strong!P@ss99")
        self.assertTrue(result)

    def test_wrong_password_raises(self):
        """Authentication with the wrong password must raise an exception."""
        self.pass_auth.register("us5_wrong", "Strong!P@ss99")
        with self.assertRaises(Exception):
            self.pass_auth.authenticate("us5_wrong", "WrongPassword!")

    def test_duplicate_registration_raises(self):
        """Registering the same username twice must raise an exception."""
        self.pass_auth.register("us5_dup", "Strong!P@ss99")
        with self.assertRaises(Exception):
            self.pass_auth.register("us5_dup", "Strong!P@ss99")

    def test_weak_password_rejected(self):
        """A password that is too short or lacks complexity must be rejected."""
        with self.assertRaises(Exception):
            self.pass_auth.register("us5_weak", "weak")

    def test_session_token_issued_and_valid(self):
        """A newly issued session token must be verifiable immediately."""
        token = self.tokens.create_token("us5_user")
        self.assertIsInstance(token, str)
        user = self.tokens.verify_token(token)
        self.assertEqual(user, "us5_user")

    def test_revoked_token_is_rejected(self):
        """A token whose jti has been added to revoked_tokens must not verify."""
        token = self.tokens.create_token("us5_user")
        payload_raw = token.split(".")[1]
        jti = json.loads(payload_raw)["jti"]
        self.tokens.revoked_tokens.add(jti)
        self.assertFalse(self.tokens.verify_token(token))

    def test_certificate_issuance_and_verification(self):
        """A freshly issued certificate must pass validity verification."""
        cert, _user_key = self.cert_auth.issue_certificate("us5_user")
        result = self.cert_auth.verify_certificate(cert)
        self.assertTrue(result)


# =============================================================================
# US6 — Internet Services: full end-to-end secure channel, email, and HTTP
# =============================================================================

class TestUS6_InternetServices(unittest.TestCase):
    """User Story 6: Secure internet services using all cryptographic modules."""

    @classmethod
    def setUpClass(cls):
        # Clean up old test artifacts
        for f in [KEYSTORE_PATH, USERS_DB_PATH]:
            if os.path.exists(f):
                os.remove(f)

        cls.suite = SecureCommunicationSuite(KEYSTORE_PATH, MASTER_PASSWORD, USERS_DB_PATH)
        cls.suite.setup_user(ALICE_USERNAME, ALICE_PASSWORD)
        cls.suite.setup_user(BOB_USERNAME,   BOB_PASSWORD)

    @classmethod
    def tearDownClass(cls):
        for f in [KEYSTORE_PATH, USERS_DB_PATH]:
            if os.path.exists(f):
                os.remove(f)

    # ── US6.1: Login / Logout flow ────────────────────────────────────────────

    def test_login_returns_valid_token(self):
        """Logging in with correct credentials should return a verifiable token."""
        token = self.suite.login(ALICE_USERNAME, ALICE_PASSWORD)
        self.assertIsInstance(token, str)
        verified = self.suite.token_manager.verify_token(token)
        self.assertEqual(verified, ALICE_USERNAME)

    def test_bad_password_login_fails(self):
        """Logging in with the wrong password must raise an exception."""
        with self.assertRaises(Exception):
            self.suite.login(ALICE_USERNAME, "WrongPassword!")

    def test_logout_invalidates_token(self):
        """After logout, the same token must no longer verify."""
        token = self.suite.login(ALICE_USERNAME, ALICE_PASSWORD)
        self.suite.logout(token)
        payload_raw = token.split(".")[1]
        jti = json.loads(payload_raw)["jti"]
        self.assertIn(jti, self.suite.token_manager.revoked_tokens)

    # ── US6.2: Symmetric encrypt / decrypt via suite façade ───────────────────

    def test_suite_encrypt_decrypt_message(self):
        """The suite's AES encrypt/decrypt methods should work end-to-end."""
        key = self.suite.generate_session_key("us6-aes-key")
        blob = self.suite.encrypt_message(SAMPLE_MESSAGE, key)
        recovered = self.suite.decrypt_message(blob, key)
        self.assertEqual(recovered, SAMPLE_MESSAGE)

    # ── US6.3: Session key distribution ──────────────────────────────────────

    def test_session_key_distribution(self):
        """The key distributed to Bob must be decryptable and match the original."""
        key = self.suite.generate_session_key("us6-dist-key")
        bob_pub = self.suite.get_user_public_key(BOB_USERNAME)
        bundle_json = self.suite.distribute_session_key("us6-dist-key", bob_pub)
        bob_priv = self.suite.get_user_private_key(BOB_USERNAME)
        recovered = KeyManager.receive_key(bundle_json, bob_priv)
        self.assertEqual(key, recovered)

    # ── US6.4: Integrity hashing via suite façade ─────────────────────────────

    def test_suite_integrity_hash(self):
        """compute_integrity_hash + verify_integrity must round-trip correctly."""
        digest = self.suite.compute_integrity_hash(SAMPLE_MESSAGE)
        self.assertTrue(self.suite.verify_integrity(SAMPLE_MESSAGE, digest))
        self.assertFalse(self.suite.verify_integrity(b"modified!", digest))

    # ── US6.5: Secure Email (hybrid encrypt + sign) ───────────────────────────

    def test_secure_email_full_flow(self):
        """Bob sends Alice a signed+encrypted email; Alice decrypts and verifies it."""
        alice_pub  = self.suite.get_user_public_key(ALICE_USERNAME)
        bob_pub    = self.suite.get_user_public_key(BOB_USERNAME)
        alice_priv = self.suite.get_user_private_key(ALICE_USERNAME)

        envelope = self.suite.send_secure_message(BOB_USERNAME, ALICE_USERNAME, SAMPLE_MESSAGE, alice_pub)
        received = self.suite.receive_secure_message(envelope, bob_pub, alice_priv)

        self.assertEqual(received["body"], SAMPLE_MESSAGE)
        self.assertEqual(received["from"], BOB_USERNAME)
        self.assertTrue(received["integrity_ok"])
        self.assertTrue(received["signature_ok"])

    def test_secure_email_wrong_private_key_fails(self):
        """Decrypting an email with the wrong private key must raise an exception."""
        alice_pub = self.suite.get_user_public_key(ALICE_USERNAME)
        bob_pub   = self.suite.get_user_public_key(BOB_USERNAME)
        # Envelope is encrypted for Alice, but we try to open with Bob's private key
        envelope = self.suite.send_secure_message(BOB_USERNAME, ALICE_USERNAME, SAMPLE_MESSAGE, alice_pub)
        bob_priv = self.suite.get_user_private_key(BOB_USERNAME)
        with self.assertRaises(Exception):
            self.suite.receive_secure_message(envelope, alice_pub, bob_priv)

    # ── US6.6: Secure Channel (TLS-like TCP handshake) ────────────────────────

    def test_secure_channel_full_handshake_and_transfer(self):
        """
        Full SecureChannel test: server and client exchange a message over
        a real local TCP socket using the TLS-like handshake protocol.
        """
        HOST = "127.0.0.1"
        PORT = 0           # OS picks a free port

        server_error   = []
        received_data  = []

        server_channel = self.suite.create_secure_channel(is_server=True)
        client_token   = self.suite.login(ALICE_USERNAME, ALICE_PASSWORD)
        client_channel = self.suite.create_secure_channel(
            is_server=False,
            session_token=client_token,
            username=ALICE_USERNAME,
        )

        # Start a real TCP server in a background thread
        listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listen_sock.bind((HOST, PORT))
        listen_sock.listen(1)
        actual_port = listen_sock.getsockname()[1]

        def server_thread():
            try:
                conn, _ = listen_sock.accept()
                server_channel.accept(conn)
                data = server_channel.recv()
                received_data.append(data)
                server_channel.send(b"Echo: " + data)
                server_channel.close()
            except Exception as e:
                server_error.append(e)
            finally:
                listen_sock.close()

        t = threading.Thread(target=server_thread, daemon=True)
        t.start()

        # Client connects and performs handshake
        client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_sock.connect((HOST, actual_port))
        client_channel.connect(client_sock, ALICE_USERNAME)

        client_channel.send(SAMPLE_MESSAGE)
        echo = client_channel.recv()
        client_channel.close()

        t.join(timeout=15)

        self.assertFalse(server_error, f"Server error: {server_error}")
        self.assertEqual(received_data[0], SAMPLE_MESSAGE)
        self.assertEqual(echo, b"Echo: " + SAMPLE_MESSAGE)

    # ── US6.7: Secure HTTP Client ─────────────────────────────────────────────

    def test_secure_http_client_request_and_response(self):
        """
        The SecureHTTPClient should produce an encrypted, signed request that
        can be parsed and verified on the server side, and the same in reverse.
        """
        alice_priv = self.suite.get_user_private_key(ALICE_USERNAME)
        alice_pub  = self.suite.get_user_public_key(ALICE_USERNAME)
        bob_priv   = self.suite.get_user_private_key(BOB_USERNAME)
        bob_pub    = self.suite.get_user_public_key(BOB_USERNAME)
        hmac_key   = self.suite._suite_hmac_key

        # Alice (client) sends a POST request to Bob (server)
        client = self.suite.create_secure_http_client(alice_priv, bob_pub)
        request_envelope = client.request("POST", "/api/message", body=SAMPLE_MESSAGE)

        # Bob parses and verifies the request
        parsed = SecureHTTPClient.parse_request(request_envelope, bob_priv, alice_pub, hmac_key)

        self.assertEqual(parsed["method"], "POST")
        self.assertEqual(parsed["path"], "/api/message")
        self.assertEqual(parsed["body"], SAMPLE_MESSAGE)
        self.assertTrue(parsed["integrity_ok"])
        self.assertTrue(parsed["signature_ok"])

        # Bob builds a signed, encrypted response
        response_envelope = SecureHTTPClient.build_response(
            status=200,
            body=b"Message received!",
            server_private_key=bob_priv,
            client_public_key=alice_pub,
            hmac_key=hmac_key,
        )

        # Alice parses the response
        response = client.parse_response(response_envelope, bob_pub, alice_priv)
        self.assertEqual(response["status"], 200)
        self.assertEqual(response["body"], b"Message received!")
        self.assertTrue(response["integrity_ok"])
        self.assertTrue(response["signature_ok"])

    # ── US6.8: System Status ──────────────────────────────────────────────────

    def test_system_status(self):
        """system_status() should report all loaded modules and keystore details."""
        status = self.suite.system_status()
        self.assertIn("keystore_keys", status)
        self.assertIn("modules_loaded", status)
        expected_modules = {
            "block_cipher", "public_key", "hashing",
            "key_manager", "authenticator", "internet_services",
        }
        self.assertEqual(set(status["modules_loaded"]), expected_modules)
        # All user RSA keys and suite keys should be present in the keystore
        self.assertIn("suite-hmac-key",       status["keystore_keys"])
        self.assertIn("suite-server-rsa",     status["keystore_keys"])
        self.assertIn("suite-server-rsa.pub", status["keystore_keys"])


# =============================================================================
# Runner
# =============================================================================

if __name__ == "__main__":
    unittest.main(verbosity=2)
