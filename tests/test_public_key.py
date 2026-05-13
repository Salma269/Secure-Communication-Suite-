import base64
import json
import queue
import unittest

from Crypto.PublicKey import RSA

from secure_suite.public_key import (
    encrypt_hybrid,
    decrypt_hybrid,
    sign_message,
    verify_signature,
    create_signed_envelope,
    open_signed_envelope,
    PublicKeyWorker,
)

# ── ANSI colors for terminal output ───────────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
CYAN   = "\033[96m"
YELLOW = "\033[93m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def _banner(title: str) -> None:
    width = 68
    print(f"\n{BOLD}{CYAN}{'─' * width}{RESET}")
    print(f"{BOLD}{CYAN}  {title}{RESET}")
    print(f"{BOLD}{CYAN}{'─' * width}{RESET}")

def _pass(msg: str) -> None:
    print(f"  {GREEN}✔  {msg}{RESET}")

def _info(msg: str) -> None:
    print(f"  {YELLOW}ℹ  {msg}{RESET}")


# ══════════════════════════════════════════════════════════════════════════════
class TestPublicKey(unittest.TestCase):
  
    # ── Setup ─────────────────────────────────────────────────────────────────

    @classmethod
    def setUpClass(cls):
        _banner("TEST SETUP — Generating RSA-2048 key pairs (Alice, Bob, Eve)")
        _info("Generating Alice's key pair ...")
        alice_key      = RSA.generate(2048)
        cls.alice_priv = alice_key
        cls.alice_pub  = alice_key.publickey()
        _pass("Alice's RSA-2048 key pair ready")

        _info("Generating Bob's key pair ...")
        bob_key        = RSA.generate(2048)
        cls.bob_priv   = bob_key
        cls.bob_pub    = bob_key.publickey()
        _pass("Bob's RSA-2048 key pair ready")

        _info("Generating Eve's key pair (adversary — used for wrong-key tests) ...")
        cls.eve_priv   = RSA.generate(2048)
        cls.eve_pub    = cls.eve_priv.publickey()
        _pass("Eve's RSA-2048 key pair ready")

        cls.message = b"Hello Bob! This is Alice."
        _pass(f"Test message set: {cls.message!r}")
        _pass("Setup complete — all tests will now run\n")

    # ── encrypt_hybrid / decrypt_hybrid ───────────────────────────────────────

    def test_encrypt_returns_required_fields(self):
        """
        encrypt_hybrid() must return a dict with all four required fields:
        encrypted_session_key, nonce, tag, ciphertext.
        """
        _banner("encrypt_hybrid — checking returned dict has all 4 required fields")
        payload = encrypt_hybrid(self.message, self.bob_pub)
        for field in ("encrypted_session_key", "nonce", "tag", "ciphertext"):
            self.assertIn(
                field, payload,
                f"encrypt_hybrid() is missing the '{field}' field in its output dict"
            )
            _pass(f"Field '{field}' is present in the output")

    def test_encrypt_decrypt_roundtrip(self):
        """
        Encrypting a message then decrypting it must recover the exact original
        plaintext bytes — the core correctness test.
        """
        _banner("encrypt_hybrid + decrypt_hybrid — full round-trip correctness")
        _info(f"Encrypting: {self.message!r} for Bob using Bob's public key")
        payload = encrypt_hybrid(self.message, self.bob_pub)
        _pass("Encryption succeeded — ciphertext produced")

        _info("Decrypting using Bob's private key ...")
        recovered = decrypt_hybrid(payload, self.bob_priv)
        _pass(f"Decryption succeeded — recovered: {recovered!r}")

        self.assertEqual(
            recovered, self.message,
            f"Round-trip failed: expected {self.message!r}, got {recovered!r}"
        )
        _pass("Recovered plaintext matches original exactly")

    def test_encrypt_produces_different_ciphertext_each_time(self):
        """
        Encrypting the same plaintext twice must produce different ciphertext
        and a different nonce each time (semantic security / fresh session key).
        """
        _banner("encrypt_hybrid — semantic security (fresh nonce per call)")
        _info("Encrypting the same message twice with the same public key ...")
        payload1 = encrypt_hybrid(self.message, self.bob_pub)
        payload2 = encrypt_hybrid(self.message, self.bob_pub)

        self.assertNotEqual(
            payload1["ciphertext"], payload2["ciphertext"],
            "SECURITY FAILURE: two encryptions of the same message produced "
            "identical ciphertext — the session key or nonce is not random"
        )
        _pass("Ciphertext differs between the two encryptions (good)")

        self.assertNotEqual(
            payload1["nonce"], payload2["nonce"],
            "SECURITY FAILURE: two encryptions produced the same nonce — "
            "nonce reuse breaks AES-EAX security"
        )
        _pass("Nonce differs between the two encryptions (good)")

    def test_decrypt_with_wrong_key_raises(self):
        """
        Decrypting a message with Eve's private key (instead of Bob's) must
        raise an exception — Eve cannot read Bob's messages.
        """
        _banner("decrypt_hybrid — wrong private key must be rejected")
        _info("Encrypting message for Bob ...")
        payload = encrypt_hybrid(self.message, self.bob_pub)
        _pass("Encryption succeeded")

        _info("Attempting to decrypt with Eve's private key (should fail) ...")
        with self.assertRaises(
            Exception,
            msg="Expected an exception when decrypting with the wrong key, but none was raised"
        ):
            decrypt_hybrid(payload, self.eve_priv)
        _pass("Exception raised correctly — Eve cannot decrypt Bob's message")

    def test_decrypt_tampered_ciphertext_raises(self):
        """
        Flipping one bit in the ciphertext must cause decryption to raise —
        the AES-EAX authentication tag detects any modification.
        """
        _banner("decrypt_hybrid — tampered ciphertext must be detected")
        payload = encrypt_hybrid(self.message, self.bob_pub)
        _pass("Original encryption succeeded")

        _info("Flipping the first byte of the ciphertext (simulating tampering) ...")
        raw        = bytearray(base64.b64decode(payload["ciphertext"]))
        raw[0]    ^= 0xFF
        payload["ciphertext"] = base64.b64encode(bytes(raw)).decode()
        _pass("Ciphertext tampered — first byte flipped")

        _info("Attempting to decrypt the tampered payload (should fail) ...")
        with self.assertRaises(
            Exception,
            msg="Expected an exception for tampered ciphertext, but decryption succeeded"
        ):
            decrypt_hybrid(payload, self.bob_priv)
        _pass("Exception raised correctly — tampering detected by authentication tag")

    def test_decrypt_tampered_tag_raises(self):
        """
        Flipping one bit in the AES-EAX authentication tag must cause
        decryption to fail — the tag exists specifically to catch this.
        """
        _banner("decrypt_hybrid — tampered authentication tag must be detected")
        payload = encrypt_hybrid(self.message, self.bob_pub)
        _pass("Original encryption succeeded")

        _info("Flipping the first byte of the authentication tag ...")
        tag_raw    = bytearray(base64.b64decode(payload["tag"]))
        tag_raw[0] ^= 0xFF
        payload["tag"] = base64.b64encode(bytes(tag_raw)).decode()
        _pass("Tag tampered — first byte flipped")

        _info("Attempting to decrypt with tampered tag (should fail) ...")
        with self.assertRaises(
            Exception,
            msg="Expected an exception for a tampered tag, but decryption succeeded"
        ):
            decrypt_hybrid(payload, self.bob_priv)
        _pass("Exception raised correctly — corrupted tag detected")

    def test_encrypt_large_message(self):
        """
        Hybrid encryption must handle messages far larger than RSA alone could
        encrypt (RSA-2048 limit is ~190 bytes; this tests 10,000 bytes).
        """
        _banner("encrypt_hybrid — large message (10,000 bytes)")
        large = b"X" * 10_000
        _info(f"Encrypting {len(large):,}-byte message (pure RSA limit is ~190 bytes) ...")
        payload   = encrypt_hybrid(large, self.bob_pub)
        _pass("Large message encrypted successfully via hybrid RSA+AES scheme")

        recovered = decrypt_hybrid(payload, self.bob_priv)
        self.assertEqual(recovered, large,
            f"Large message round-trip failed: length mismatch ({len(recovered)} vs {len(large)})")
        _pass(f"Large message decrypted correctly — all {len(large):,} bytes match")

    def test_encrypt_empty_message(self):
        """
        Encrypting an empty byte string must succeed and decrypt back to b''.
        """
        _banner("encrypt_hybrid — edge case: empty message (b'')")
        _info("Encrypting empty byte string ...")
        payload   = encrypt_hybrid(b"", self.bob_pub)
        _pass("Empty message encrypted without error")

        recovered = decrypt_hybrid(payload, self.bob_priv)
        self.assertEqual(recovered, b"",
            f"Expected b'' after decryption, got {recovered!r}")
        _pass("Empty message decrypted correctly back to b''")

    # ── sign_message / verify_signature ───────────────────────────────────────

    def test_sign_and_verify(self):
        """
        A valid signature produced by sign_message() must pass verification
        with the correct public key — basic signing correctness.
        """
        _banner("sign_message + verify_signature — valid signature must verify")
        _info(f"Alice signing: {self.message!r} with her private key ...")
        sig = sign_message(self.message, self.alice_priv)
        _pass(f"Signature produced ({len(sig)} bytes)")

        _info("Verifying signature using Alice's public key ...")
        result = verify_signature(self.message, sig, self.alice_pub)
        self.assertTrue(result,
            "verify_signature() returned False for a valid signature — signing is broken")
        _pass("Signature verified successfully — authenticity confirmed")

    def test_verify_wrong_public_key_returns_false(self):
        """
        Verifying Alice's signature with Bob's public key must return False —
        a signature is only valid for the key that created it.
        """
        _banner("verify_signature — wrong public key must return False")
        _info("Alice signs the message ...")
        sig = sign_message(self.message, self.alice_priv)
        _pass("Signature produced using Alice's private key")

        _info("Attempting verification with Bob's public key (should fail) ...")
        result = verify_signature(self.message, sig, self.bob_pub)
        self.assertFalse(result,
            "SECURITY FAILURE: verify_signature() returned True with the wrong public key")
        _pass("Correctly returned False — Bob's key cannot verify Alice's signature")

    def test_verify_tampered_message_returns_false(self):
        """
        Verifying a signature against a modified version of the original
        message must return False — any change to the message invalidates it.
        """
        _banner("verify_signature — modified message must invalidate signature")
        sig      = sign_message(self.message, self.alice_priv)
        tampered = self.message + b"!"
        _info(f"Original : {self.message!r}")
        _info(f"Tampered : {tampered!r}  (appended '!')")

        result = verify_signature(tampered, sig, self.alice_pub)
        self.assertFalse(result,
            "SECURITY FAILURE: signature verified against a tampered message")
        _pass("Correctly returned False — message modification detected")

    def test_verify_tampered_signature_returns_false(self):
        """
        Flipping one byte in the signature must cause verification to fail —
        a corrupted signature must never pass.
        """
        _banner("verify_signature — corrupted signature must return False")
        sig        = bytearray(sign_message(self.message, self.alice_priv))
        _info(f"Original signature length: {len(sig)} bytes")
        sig[0]    ^= 0xFF
        _info("Flipped first byte of signature (simulating corruption) ...")

        result = verify_signature(self.message, bytes(sig), self.alice_pub)
        self.assertFalse(result,
            "SECURITY FAILURE: corrupted signature passed verification")
        _pass("Correctly returned False — corrupted signature rejected")

    def test_sign_returns_bytes(self):
        """
        sign_message() must return raw bytes, not a string or other type.
        """
        _banner("sign_message — return type must be bytes")
        sig = sign_message(self.message, self.alice_priv)
        self.assertIsInstance(sig, bytes,
            f"sign_message() returned {type(sig).__name__}, expected bytes")
        _pass(f"Return type confirmed as bytes (length: {len(sig)} bytes)")

    def test_different_signers_produce_different_signatures(self):
        """
        Alice and Bob signing the same message must produce different signatures
        since they use different private keys.
        """
        _banner("sign_message — different private keys produce different signatures")
        _info("Alice and Bob both sign the same message ...")
        sig_alice = sign_message(self.message, self.alice_priv)
        sig_bob   = sign_message(self.message, self.bob_priv)

        self.assertNotEqual(sig_alice, sig_bob,
            "SECURITY FAILURE: two different private keys produced identical signatures")
        _pass("Alice's and Bob's signatures differ — correct, each key is unique")

    # ── create_signed_envelope / open_signed_envelope ─────────────────────────

    def test_envelope_roundtrip(self):
        """
        Creating an envelope then opening it must recover the exact original
        plaintext — the core end-to-end correctness test for the high-level API.
        """
        _banner("create_signed_envelope + open_signed_envelope — full round-trip")
        _info(f"Alice creates a signed envelope for Bob: {self.message!r}")
        envelope  = create_signed_envelope(self.message, self.alice_priv, self.bob_pub)
        _pass(f"Envelope created ({len(envelope)} characters of JSON)")

        _info("Bob opens and verifies the envelope ...")
        recovered = open_signed_envelope(envelope, self.bob_priv, self.alice_pub)
        self.assertEqual(recovered, self.message,
            f"Round-trip failed: expected {self.message!r}, got {recovered!r}")
        _pass(f"Bob recovered: {recovered!r} — matches original exactly")

    def test_envelope_returns_valid_json(self):
        """
        create_signed_envelope() must return a valid JSON string that can be
        safely transmitted as text over any channel.
        """
        _banner("create_signed_envelope — output must be valid JSON")
        envelope = create_signed_envelope(self.message, self.alice_priv, self.bob_pub)
        _info(f"Envelope preview: {envelope[:80]}...")

        self.assertIsInstance(envelope, str,
            f"Expected str, got {type(envelope).__name__}")
        _pass("Output is a Python str — safe for text transmission")

        parsed = json.loads(envelope)
        self.assertIsInstance(parsed, dict,
            "Envelope JSON did not parse to a dict")
        _pass(f"JSON parsed successfully — contains keys: {list(parsed.keys())}")

    def test_envelope_wrong_recipient_raises(self):
        """
        Eve using her own private key to open an envelope addressed to Bob
        must raise — she cannot decrypt what was encrypted for Bob.
        """
        _banner("open_signed_envelope — wrong recipient private key must be rejected")
        envelope = create_signed_envelope(self.message, self.alice_priv, self.bob_pub)
        _pass("Alice created envelope addressed to Bob")

        _info("Eve attempts to open the envelope with her private key (should fail) ...")
        with self.assertRaises(
            Exception,
            msg="Expected an exception when Eve opens Bob's envelope, but none was raised"
        ):
            open_signed_envelope(envelope, self.eve_priv, self.alice_pub)
        _pass("Exception raised correctly — Eve cannot open an envelope addressed to Bob")

    def test_envelope_wrong_sender_pub_raises(self):
        """
        Using Eve's public key to verify Alice's signature inside the envelope
        must raise ValueError — the signature check proves who sent it.
        """
        _banner("open_signed_envelope — wrong sender public key must fail signature check")
        envelope = create_signed_envelope(self.message, self.alice_priv, self.bob_pub)
        _pass("Alice created and signed the envelope")

        _info("Bob opens but verifies against Eve's public key (should fail) ...")
        with self.assertRaises(
            ValueError,
            msg="Expected ValueError for wrong sender public key, but none was raised"
        ):
            open_signed_envelope(envelope, self.bob_priv, self.eve_pub)
        _pass("ValueError raised correctly — Eve's key cannot verify Alice's signature")

    def test_envelope_tampered_ciphertext_raises(self):
        """
        Modifying one character in the transmitted JSON must cause opening to
        fail — any tampering in transit is detected.
        """
        _banner("open_signed_envelope — tampered JSON wire data must be detected")
        envelope = create_signed_envelope(self.message, self.alice_priv, self.bob_pub)
        _pass("Original envelope created successfully")

        mid      = len(envelope) // 2
        tampered = envelope[:mid] + ("X" if envelope[mid] != "X" else "Y") + envelope[mid + 1:]
        _info(f"Flipped character at position {mid} of the JSON string (simulating MITM) ...")

        with self.assertRaises(
            Exception,
            msg="Expected an exception for tampered envelope JSON, but none was raised"
        ):
            open_signed_envelope(tampered, self.bob_priv, self.alice_pub)
        _pass("Exception raised correctly — in-transit modification detected")

    def test_envelope_confidentiality(self):
        """
        The transmitted JSON envelope must not contain the plaintext in any
        readable form — encryption must hide the message content completely.
        """
        _banner("create_signed_envelope — plaintext must not appear in envelope JSON")
        secret   = b"top secret payload"
        _info(f"Secret message: {secret!r}")
        envelope = create_signed_envelope(secret, self.alice_priv, self.bob_pub)

        self.assertNotIn(
            secret.decode(), envelope,
            "SECURITY FAILURE: plaintext appears in readable form inside the envelope JSON"
        )
        _pass("Plaintext not found anywhere in the envelope JSON — confidentiality confirmed")

    def test_envelope_large_message(self):
        """
        The signed envelope must handle 50,000-byte payloads — verifying
        the hybrid encryption scales beyond RSA's size limit.
        """
        _banner("create_signed_envelope — large payload (50,000 bytes)")
        large = b"A" * 50_000
        _info(f"Creating signed envelope for {len(large):,}-byte message ...")
        envelope  = create_signed_envelope(large, self.alice_priv, self.bob_pub)
        _pass(f"Large envelope created ({len(envelope):,} JSON characters)")

        recovered = open_signed_envelope(envelope, self.bob_priv, self.alice_pub)
        self.assertEqual(recovered, large,
            f"Large envelope round-trip failed: got {len(recovered)} bytes, expected {len(large)}")
        _pass(f"All {len(large):,} bytes recovered correctly")

    def test_envelope_empty_message(self):
        """
        A signed envelope wrapping an empty byte string must round-trip
        correctly back to b''.
        """
        _banner("create_signed_envelope — edge case: empty plaintext (b'')")
        _info("Creating signed envelope with empty plaintext ...")
        envelope  = create_signed_envelope(b"", self.alice_priv, self.bob_pub)
        _pass("Empty envelope created successfully")

        recovered = open_signed_envelope(envelope, self.bob_priv, self.alice_pub)
        self.assertEqual(recovered, b"",
            f"Expected b'' from empty envelope, got {recovered!r}")
        _pass("Empty message recovered correctly as b''")

    # ── PublicKeyWorker ────────────────────────────────────────────────────────

    def _start_worker(self):
        """Helper — create, start, and return a fresh worker with its queues."""
        in_q   = queue.Queue()
        out_q  = queue.Queue()
        worker = PublicKeyWorker(in_q, out_q)
        worker.start()
        return worker, in_q, out_q

    def test_worker_encrypt_decrypt(self):
        """
        The worker thread must correctly encrypt a message and then decrypt it
        via the input/result queues, recovering the original plaintext.
        """
        _banner("PublicKeyWorker — encrypt then decrypt cycle via queues")
        worker, in_q, out_q = self._start_worker()
        _pass("Worker thread started")

        _info(f"Sending encrypt task for: {self.message!r}")
        in_q.put({
            "op": "encrypt", "data": self.message,
            "pub_key": self.bob_pub, "result_id": 1,
        })
        enc_result = out_q.get(timeout=5)
        self.assertIsNone(enc_result["error"],
            f"Encrypt task returned an error: {enc_result['error']}")
        self.assertEqual(enc_result["result_id"], 1)
        _pass("Encrypt task completed — result_id=1 echoed correctly, no error")

        _info("Sending decrypt task using the encrypted output ...")
        in_q.put({
            "op": "decrypt", "data": enc_result["result"],
            "priv_key": self.bob_priv, "result_id": 2,
        })
        dec_result = out_q.get(timeout=5)
        self.assertIsNone(dec_result["error"],
            f"Decrypt task returned an error: {dec_result['error']}")
        self.assertEqual(dec_result["result_id"], 2)
        self.assertEqual(dec_result["result"], self.message,
            f"Worker decrypt returned {dec_result['result']!r}, expected {self.message!r}")
        _pass(f"Decrypt task completed — recovered: {dec_result['result']!r}")

        in_q.put(None)
        worker.join(timeout=3)
        _pass("Worker stopped cleanly after receiving None")

    def test_worker_unknown_op_returns_error(self):
        """
        Sending an unknown operation name must not crash the worker thread.
        The worker must return an error dict and stay alive for future tasks.
        """
        _banner("PublicKeyWorker — unknown operation must return error dict, not crash")
        worker, in_q, out_q = self._start_worker()
        _pass("Worker thread started")

        _info("Sending task with unknown op='explode' ...")
        in_q.put({"op": "explode", "data": b"", "result_id": 99})
        result = out_q.get(timeout=5)

        self.assertIsNotNone(result["error"],
            "Expected an error message in result['error'], but it was None")
        self.assertIsNone(result["result"],
            f"Expected result['result'] to be None on error, got {result['result']!r}")
        self.assertEqual(result["result_id"], 99,
            f"result_id was not echoed correctly: got {result['result_id']}, expected 99")
        _pass(f"Error returned correctly: '{result['error']}'")
        _pass("Worker thread did not crash — error was isolated to this task")

        in_q.put(None)
        worker.join(timeout=3)
        _pass("Worker stopped cleanly after the failed task")

    def test_worker_wrong_key_returns_error(self):
        """
        When a decrypt task fails because of the wrong private key, the worker
        must return an error dict — not crash or hang.
        """
        _banner("PublicKeyWorker — failed decryption (wrong key) must return error dict")
        worker, in_q, out_q = self._start_worker()

        _info("Encrypting for Bob ...")
        in_q.put({
            "op": "encrypt", "data": self.message,
            "pub_key": self.bob_pub, "result_id": 1,
        })
        enc_result = out_q.get(timeout=5)
        _pass("Encryption task succeeded")

        _info("Attempting to decrypt with Eve's private key instead of Bob's ...")
        in_q.put({
            "op": "decrypt", "data": enc_result["result"],
            "priv_key": self.eve_priv, "result_id": 2,
        })
        dec_result = out_q.get(timeout=5)
        self.assertIsNotNone(dec_result["error"],
            "Expected error when decrypting with wrong key, but error was None")
        self.assertIsNone(dec_result["result"],
            f"Expected result to be None on failure, got {dec_result['result']!r}")
        _pass(f"Error returned correctly: '{dec_result['error']}'")
        _pass("Worker thread survived the failed decryption and remains operational")

        in_q.put(None)
        worker.join(timeout=3)

    def test_worker_stops_on_none(self):
        """
        Sending None to the input queue must cause the worker thread to exit
        cleanly — this is the graceful shutdown mechanism.
        """
        _banner("PublicKeyWorker — None sentinel must stop the worker thread")
        worker, in_q, _ = self._start_worker()
        _pass("Worker thread started and running")

        _info("Sending None to the input queue (graceful shutdown signal) ...")
        in_q.put(None)
        worker.join(timeout=3)

        self.assertFalse(worker.is_alive(),
            "Worker thread is still alive after receiving None — shutdown failed")
        _pass("Worker thread exited cleanly after receiving None")

    def test_worker_processes_multiple_tasks(self):
        """
        The worker must correctly process multiple sequential tasks without
        dropping or mixing up results.
        """
        _banner("PublicKeyWorker — multiple sequential tasks must all succeed")
        worker, in_q, out_q = self._start_worker()
        _pass("Worker thread started")

        messages = [b"message one", b"message two", b"message three"]
        _info(f"Queuing {len(messages)} encrypt tasks ...")
        for i, msg in enumerate(messages):
            in_q.put({
                "op": "encrypt", "data": msg,
                "pub_key": self.bob_pub, "result_id": i,
            })

        results = [out_q.get(timeout=5) for _ in messages]
        self.assertEqual(len(results), len(messages),
            f"Expected {len(messages)} results, got {len(results)}")

        for i, r in enumerate(results):
            self.assertIsNone(r["error"],
                f"Task {i} returned an unexpected error: {r['error']}")
            _pass(f"Task result_id={r['result_id']} — completed with no error")

        _pass(f"All {len(messages)} tasks processed correctly")

        in_q.put(None)
        worker.join(timeout=3)
        _pass("Worker stopped cleanly after processing all tasks")


if __name__ == "__main__":
    unittest.main(verbosity=2)
