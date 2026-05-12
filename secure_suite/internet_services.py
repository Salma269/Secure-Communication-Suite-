from __future__ import annotations

import base64
import datetime
import hmac as _hmac_mod
import json
import os
import socket
import struct
from typing import Optional

# ── Internal module imports ────────────────────────────────────────────────────
from .block_cipher import AESCipher
from .public_key import (
    encrypt_hybrid, decrypt_hybrid, sign_message, verify_signature,
    create_signed_envelope, open_signed_envelope, generate_rsa_keypair,
    export_key_pem, import_key_pem, RSA
)
from .hashing import DataHasher, MessageAuthenticator
from .key_manager import KeyManager
from .authenticator import (
    PasswordAuthenticator,
    CertificateAuthenticator,
    SessionTokenManager,
)
from .exceptions import (
    SCSError,
    AuthenticationFailedError,
    SessionTokenError,
    KeyNotFoundError,
)

# ── Constants ─────────────────────────────────────────────────────────────────

_NONCE_SIZE = 16          # bytes for channel nonces
_HANDSHAKE_TIMEOUT = 10   # seconds
_MSG_HEADER_SIZE = 4      # big-endian uint32 length prefix


# ── Wire helpers ──────────────────────────────────────────────────────────────

def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _send_msg(sock: socket.socket, envelope: dict) -> None:
    raw = json.dumps(envelope).encode("utf-8")
    sock.sendall(struct.pack(">I", len(raw)) + raw)


def _recv_msg(sock: socket.socket) -> dict:
    header = _recv_exactly(sock, _MSG_HEADER_SIZE)
    length = struct.unpack(">I", header)[0]
    raw = _recv_exactly(sock, length)
    return json.loads(raw.decode("utf-8"))


def _recv_exactly(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed prematurely during receive.")
        buf += chunk
    return buf


# ─────────────────────────────────────────────────────────────────────────────
# 1. SecureChannel — TLS-like encrypted socket session
# ─────────────────────────────────────────────────────────────────────────────

class SecureChannel:
    def __init__(
        self,
        private_key: RSA.RsaKey,
        public_key: RSA.RsaKey,
        hmac_key: bytes,
        is_server: bool = False,
        session_token: Optional[str] = None,
        token_manager: Optional[SessionTokenManager] = None,
    ) -> None:
        self._priv = private_key
        self._pub = public_key
        self._hmac_key = hmac_key
        self._is_server = is_server
        self._session_token = session_token
        self._token_manager = token_manager
        self._session_aes_key: Optional[bytes] = None
        self._cipher: Optional[AESCipher] = None
        self._sock: Optional[socket.socket] = None
        self._peer_username: Optional[str] = None
        self._established = False
        self._authenticator = MessageAuthenticator(hmac_key)

    # ── Server side ───────────────────────────────────────────────────────────

    def accept(self, conn: socket.socket) -> None:
        self._sock = conn
        self._server_handshake()

    def _server_handshake(self) -> None:
        # [1] Receive HELLO
        hello = _recv_msg(self._sock)
        if hello["type"] != "HELLO":
            raise SCSError("Expected HELLO")
        client_nonce = _b64d(hello["payload"])
        client_username = hello.get("username", "unknown")

        # Verify session token if a token manager is configured
        if self._token_manager:
            token = hello.get("token", "")
            verified_user = self._token_manager.verify_token(token)
            if not verified_user:
                _send_msg(self._sock, {"type": "ERROR", "payload": "Invalid or expired token"})
                raise AuthenticationFailedError("Client token verification failed")
            self._peer_username = verified_user
        else:
            self._peer_username = client_username

        # [2] Send SERVER_PUB + server nonce
        server_nonce = os.urandom(_NONCE_SIZE)
        pub_pem = export_key_pem(self._pub)
        _send_msg(self._sock, {
            "type":    "SERVER_PUB",
            "payload": _b64e(pub_pem),
            "nonce":   _b64e(server_nonce),
        })

        # [4] Receive KEY_EXCHANGE
        kex = _recv_msg(self._sock)
        if kex["type"] != "KEY_EXCHANGE":
            raise SCSError("Expected KEY_EXCHANGE")
        
        encrypted_aes_payload = json.loads(_b64d(kex["payload"]).decode("utf-8"))
        kex_hmac = kex.get("hmac", "")

        # Verify HMAC over (client_nonce ‖ server_nonce) to authenticate the exchange
        expected_mac = self._authenticator.hmac_sign(client_nonce + server_nonce)
        if not _hmac_mod.compare_digest(expected_mac, kex_hmac):
            raise SCSError("Key exchange HMAC verification failed.")

        # Decrypt the AES session key with server's RSA private key using hybrid decryption
        self._session_aes_key = decrypt_hybrid(encrypted_aes_payload, self._priv)
        self._cipher = AESCipher(self._session_aes_key)

        # [5] Send ACK with HMAC to confirm establishment
        ack_mac = self._authenticator.hmac_sign(b"ACK" + server_nonce)
        _send_msg(self._sock, {
            "type":    "ACK",
            "payload": _b64e(b"SESSION_ESTABLISHED"),
            "hmac":    ack_mac,
        })
        self._established = True

    # ── Client side ───────────────────────────────────────────────────────────

    def connect(self, conn: socket.socket, username: str) -> None:
        self._sock = conn
        self._client_handshake(username)

    def _client_handshake(self, username: str) -> None:
        # [1] Send HELLO with client nonce and session token
        client_nonce = os.urandom(_NONCE_SIZE)
        _send_msg(self._sock, {
            "type":     "HELLO",
            "payload":  _b64e(client_nonce),
            "username": username,
            "token":    self._session_token or "",
        })

        # [2] Receive SERVER_PUB + server nonce
        srv = _recv_msg(self._sock)
        if srv["type"] == "ERROR":
            raise AuthenticationFailedError(f"Server rejected connection: {srv['payload']}")
        if srv["type"] != "SERVER_PUB":
            raise SCSError("Expected SERVER_PUB")
            
        server_pub_pem = _b64d(srv["payload"])
        server_nonce = _b64d(srv["nonce"])
        server_pub = import_key_pem(server_pub_pem)

        # [3] Generate fresh AES-256 session key
        self._session_aes_key = os.urandom(32)
        self._cipher = AESCipher(self._session_aes_key)

        # [4] Send KEY_EXCHANGE: RSA-encrypt AES key + HMAC over both nonces
        encrypted_key_payload = encrypt_hybrid(self._session_aes_key, server_pub)
        kex_hmac = self._authenticator.hmac_sign(client_nonce + server_nonce)
        
        _send_msg(self._sock, {
            "type":    "KEY_EXCHANGE",
            "payload": _b64e(json.dumps(encrypted_key_payload).encode("utf-8")),
            "hmac":    kex_hmac,
        })

        # [5] Receive and verify ACK
        ack = _recv_msg(self._sock)
        if ack["type"] != "ACK":
            raise SCSError("Expected ACK")
        expected_ack_mac = self._authenticator.hmac_sign(b"ACK" + server_nonce)
        if not _hmac_mod.compare_digest(expected_ack_mac, ack.get("hmac", "")):
            raise SCSError("ACK HMAC verification failed — possible man-in-the-middle.")
        self._established = True

    # ── Data transfer ─────────────────────────────────────────────────────────

    def send(self, data: bytes) -> None:
        if not self._established or self._cipher is None:
            raise SCSError("Channel not established. Call connect() or accept() first.")
        token = self._cipher.encrypt(data)           # IV ‖ ciphertext
        mac = self._authenticator.hmac_sign(token)
        _send_msg(self._sock, {
            "type":    "DATA",
            "payload": _b64e(token),
            "hmac":    mac,
        })

    def recv(self) -> bytes:
        if not self._established or self._cipher is None:
            raise SCSError("Channel not established.")
        msg = _recv_msg(self._sock)
        if msg["type"] == "CLOSE":
            raise ConnectionError("Remote party closed the channel.")
        if msg["type"] != "DATA":
            raise SCSError(f"Expected DATA, got {msg['type']}")
            
        token = _b64d(msg["payload"])
        received_mac = msg.get("hmac", "")
        expected_mac = self._authenticator.hmac_sign(token)
        if not _hmac_mod.compare_digest(expected_mac, received_mac):
            raise SCSError(
                "HMAC verification failed — message may have been tampered with in transit."
            )
        return self._cipher.decrypt(token)

    def close(self) -> None:
        if self._sock:
            try:
                _send_msg(self._sock, {"type": "CLOSE", "payload": ""})
            except Exception:
                pass
            self._sock.close()
        # Zero session key bytes in memory
        if self._session_aes_key:
            self._session_aes_key = bytes(len(self._session_aes_key))
        self._cipher = None
        self._established = False

    @property
    def is_established(self) -> bool:
        return self._established

    @property
    def peer_username(self) -> Optional[str]:
        return self._peer_username


# ─────────────────────────────────────────────────────────────────────────────
# 2. SecureEmailService
# ─────────────────────────────────────────────────────────────────────────────

class SecureEmailService:
    @staticmethod
    def compose(
        sender_username: str,
        recipient_username: str,
        subject: str,
        body: bytes,
        sender_private_key: RSA.RsaKey,
        recipient_public_key: RSA.RsaKey,
    ) -> dict:
        # Utilize public_key.py's ready-to-use digital envelope
        envelope_json = create_signed_envelope(body, sender_private_key, recipient_public_key)
        
        return {
            "from":          sender_username,
            "to":            recipient_username,
            "subject_hash":  DataHasher().hash_data(subject.encode("utf-8")),
            "envelope_json": envelope_json,
            "timestamp":     datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    @staticmethod
    def open_email(
        envelope: dict,
        recipient_private_key: RSA.RsaKey,
        sender_public_key: RSA.RsaKey,
    ) -> dict:
        # Utilize public_key.py's envelope unpacking
        body = open_signed_envelope(envelope["envelope_json"], recipient_private_key, sender_public_key)

        return {
            "from":         envelope["from"],
            "to":           envelope["to"],
            "body":         body,
            "timestamp":    envelope["timestamp"],
            "integrity_ok": True,
            "signature_ok": True,
        }


# ─────────────────────────────────────────────────────────────────────────────
# 3. SecureHTTPClient
# ─────────────────────────────────────────────────────────────────────────────

class SecureHTTPClient:
    def __init__(
        self,
        client_private_key: RSA.RsaKey,
        server_public_key: RSA.RsaKey,
        hmac_key: bytes,
    ) -> None:
        self._client_priv = client_private_key
        self._server_pub  = server_public_key
        self._authenticator = MessageAuthenticator(hmac_key)

    def request(
        self,
        method: str,
        path: str,
        body: bytes = b"",
        headers: Optional[dict] = None,
    ) -> dict:
        session_key = os.urandom(32)
        cipher      = AESCipher(session_key)
        body_enc    = cipher.encrypt(body)
        body_hmac   = self._authenticator.hmac_sign(body_enc)
        
        key_enc_dict = encrypt_hybrid(session_key, self._server_pub)
        
        signable    = f"{method.upper()}:{path}:{body_hmac}".encode("utf-8")
        signature   = sign_message(signable, self._client_priv)

        return {
            "method":    method.upper(),
            "path":      path,
            "headers":   headers or {},
            "body_enc":  _b64e(body_enc),
            "body_hmac": body_hmac,
            "key_enc":   _b64e(json.dumps(key_enc_dict).encode("utf-8")),
            "signature": _b64e(signature),
            "timestamp": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    @staticmethod
    def parse_request(
        envelope: dict,
        server_private_key: RSA.RsaKey,
        client_public_key: RSA.RsaKey,
        hmac_key: bytes,
    ) -> dict:
        authenticator = MessageAuthenticator(hmac_key)
        
        body_enc      = _b64d(envelope["body_enc"])
        received_hmac = envelope["body_hmac"]
        key_enc_dict  = json.loads(_b64d(envelope["key_enc"]).decode("utf-8"))
        signature     = _b64d(envelope["signature"])
        method        = envelope["method"]
        path          = envelope["path"]

        # Integrity check
        integrity_ok = authenticator.hmac_verify(body_enc, received_hmac)

        # Signature check
        signable     = f"{method}:{path}:{received_hmac}".encode("utf-8")
        signature_ok = verify_signature(signable, signature, client_public_key)

        # Decrypt body
        session_key = decrypt_hybrid(key_enc_dict, server_private_key)
        body        = AESCipher(session_key).decrypt(body_enc)

        return {
            "method":       method,
            "path":         path,
            "headers":      envelope.get("headers", {}),
            "body":         body,
            "integrity_ok": integrity_ok,
            "signature_ok": signature_ok,
            "timestamp":    envelope.get("timestamp"),
        }

    @staticmethod
    def build_response(
        status: int,
        body: bytes,
        server_private_key: RSA.RsaKey,
        client_public_key: RSA.RsaKey,
        hmac_key: bytes,
    ) -> dict:
        authenticator = MessageAuthenticator(hmac_key)
        session_key = os.urandom(32)
        body_enc    = AESCipher(session_key).encrypt(body)
        body_hmac   = authenticator.hmac_sign(body_enc)
        key_enc_dict = encrypt_hybrid(session_key, client_public_key)
        signature   = sign_message(
            f"{status}:{body_hmac}".encode("utf-8"),
            server_private_key,
        )
        return {
            "status":    status,
            "body_enc":  _b64e(body_enc),
            "body_hmac": body_hmac,
            "key_enc":   _b64e(json.dumps(key_enc_dict).encode("utf-8")),
            "signature": _b64e(signature),
        }

    def parse_response(
        self,
        envelope: dict,
        server_public_key: RSA.RsaKey,
        client_private_key: RSA.RsaKey,
    ) -> dict:
        body_enc      = _b64d(envelope["body_enc"])
        key_enc_dict  = json.loads(_b64d(envelope["key_enc"]).decode("utf-8"))
        signature     = _b64d(envelope["signature"])
        status        = envelope["status"]
        received_hmac = envelope["body_hmac"]

        integrity_ok = self._authenticator.hmac_verify(body_enc, received_hmac)
        signable     = f"{status}:{received_hmac}".encode("utf-8")
        signature_ok = verify_signature(signable, signature, server_public_key)
        session_key  = decrypt_hybrid(key_enc_dict, client_private_key)
        body         = AESCipher(session_key).decrypt(body_enc)

        return {
            "status":       status,
            "body":         body,
            "integrity_ok": integrity_ok,
            "signature_ok": signature_ok,
        }


# ─────────────────────────────────────────────────────────────────────────────
# 4. SecureCommunicationSuite — Main Façade
# ─────────────────────────────────────────────────────────────────────────────

class SecureCommunicationSuite:
    def __init__(
        self,
        keystore_path: str,
        keystore_password: str,
        user_db_path: str = "scs_users.json",
    ) -> None:
        # ── Tier 1: Primitives (stateless, used via class methods) ────────────
        self.aes  = AESCipher
        self.hash = DataHasher()

        # ── Tier 2: Services ──────────────────────────────────────────────────
        self.key_manager    = KeyManager(keystore_path, keystore_password)
        self._server_secret = os.urandom(32)
        self.password_auth  = PasswordAuthenticator(user_db_path)
        self.cert_auth      = CertificateAuthenticator()
        self.token_manager  = SessionTokenManager(self._server_secret)

        # Suite-wide HMAC key — generated once and stored in the keystore
        try:
            self._suite_hmac_key = self.key_manager.load_key("suite-hmac-key")
        except KeyNotFoundError:
            self._suite_hmac_key = self.key_manager.generate_hmac_key("suite-hmac-key")

        # Suite server RSA key pair — persisted across restarts via keystore
        try:
            self._server_priv = self.key_manager.load_rsa_private_key("suite-server-rsa")
            self._server_pub  = self.key_manager.load_rsa_public_key("suite-server-rsa.pub")
        except KeyNotFoundError:
            priv_pem, pub_pem = self.key_manager.generate_rsa_keypair("suite-server-rsa")
            # The above call stored the keys under 'suite-server-rsa' and 'suite-server-rsa.pub'
            self._server_priv = self.key_manager.load_rsa_private_key("suite-server-rsa")
            self._server_pub  = self.key_manager.load_rsa_public_key("suite-server-rsa.pub")

    # ── User Story 1: Block Cipher ────────────────────────────────────────────

    def encrypt_message(self, plaintext: bytes, aes_key: bytes) -> bytes:
        return AESCipher(aes_key).encrypt(plaintext)

    def decrypt_message(self, token: bytes, aes_key: bytes) -> bytes:
        return AESCipher(aes_key).decrypt(token)

    # ── User Story 2: Public Key Cryptosystem ─────────────────────────────────

    def send_secure_message(
        self,
        sender_username: str,
        recipient_username: str,
        plaintext: bytes,
        recipient_public_key: RSA.RsaKey,
    ) -> dict:
        sender_priv = self.get_user_private_key(sender_username)
        return SecureEmailService.compose(
            sender_username=sender_username,
            recipient_username=recipient_username,
            subject="SCS Secure Message",
            body=plaintext,
            sender_private_key=sender_priv,
            recipient_public_key=recipient_public_key,
        )

    def receive_secure_message(
        self,
        envelope: dict,
        sender_public_key: RSA.RsaKey,
        recipient_private_key: RSA.RsaKey,
    ) -> dict:
        return SecureEmailService.open_email(
            envelope=envelope,
            recipient_private_key=recipient_private_key,
            sender_public_key=sender_public_key,
        )

    # ── User Story 3: Hashing ─────────────────────────────────────────────────

    def compute_integrity_hash(self, data: bytes) -> str:
        return self.hash.hash_data(data)

    def verify_integrity(self, data: bytes, expected_hash: str) -> bool:
        return self.hash.verify_hash(data, expected_hash)

    # ── User Story 4: Key Management ──────────────────────────────────────────

    def generate_session_key(self, alias: str) -> bytes:
        return self.key_manager.generate_aes_key(alias)

    def distribute_session_key(self, alias: str, recipient_public_key: RSA.RsaKey) -> str:
        return self.key_manager.distribute_key(alias, recipient_public_key)

    # ── User Story 5: Authentication ──────────────────────────────────────────

    def setup_user(self, username: str, password: str) -> None:
        self.password_auth.register(username, password)
        self.key_manager.generate_rsa_keypair(f"user-rsa-{username}")
        # Note: CertificateAuthenticator acts as its own entity in this suite
        # It handles generating hazmat keys and certs internally.
        self.cert_auth.issue_certificate(username)

    def login(self, username: str, password: str) -> str:
        self.password_auth.authenticate(username, password)
        return self.token_manager.create_token(username)

    def logout(self, token: str) -> None:
        try:
            # Token format: "{header_json}.{payload_json}.{signature}"
            # The payload part is raw JSON (not base64), so parse it directly.
            payload_raw = token.split('.')[1]
            jti = json.loads(payload_raw)["jti"]
            self.token_manager.revoked_tokens.add(jti)
        except Exception:
            pass

    def get_user_public_key(self, username: str) -> RSA.RsaKey:
        return self.key_manager.load_rsa_public_key(f"user-rsa-{username}.pub")

    def get_user_private_key(self, username: str) -> RSA.RsaKey:
        return self.key_manager.load_rsa_private_key(f"user-rsa-{username}")

    # ── User Story 6: Internet Services ───────────────────────────────────────

    def create_secure_channel(
        self,
        is_server: bool,
        session_token: Optional[str] = None,
        username: Optional[str] = None,
    ) -> SecureChannel:
        if is_server:
            priv = self._server_priv
            pub  = self._server_pub
        else:
            if username:
                try:
                    priv = self.get_user_private_key(username)
                    pub  = self.get_user_public_key(username)
                except KeyNotFoundError:
                    priv = self._server_priv
                    pub  = self._server_pub
            else:
                priv = self._server_priv
                pub  = self._server_pub

        return SecureChannel(
            private_key=priv,
            public_key=pub,
            hmac_key=self._suite_hmac_key,
            is_server=is_server,
            session_token=session_token,
            token_manager=self.token_manager if is_server else None,
        )

    def create_secure_http_client(
        self,
        client_private_key: RSA.RsaKey,
        server_public_key: RSA.RsaKey,
    ) -> SecureHTTPClient:
        return SecureHTTPClient(
            client_private_key,
            server_public_key,
            self._suite_hmac_key,
        )

    # ── Diagnostics ───────────────────────────────────────────────────────────

    def system_status(self) -> dict:
        return {
            "keystore_keys":     self.key_manager.list_keys(),
            "ca_cert_subject":   str(self.cert_auth.ca_name),
            "modules_loaded": [
                "block_cipher",
                "public_key",
                "hashing",
                "key_manager",
                "authenticator",
                "internet_services",
            ],
        }
