import os
import json
import time
import secrets
import hmac
import hashlib
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from datetime import datetime, timedelta, timezone
# --- Exceptions ---
class AuthenticationError(Exception):
    pass

class AccountLockedError(AuthenticationError):
    pass

class PasswordAuthenticator:
    def __init__(self, db_path="users.json"):
        self.db_path = db_path
        self.lockout_threshold = 5
        self.lockout_duration = 900  # 15 minutes
        self.users = self._load_db()

    def _load_db(self):
        if os.path.exists(self.db_path):
            try:
                with open(self.db_path, 'r') as f:
                    return json.load(f)
            except json.JSONDecodeError:
                return {}
        return {}

    def _save_db(self):
        with open(self.db_path, 'w') as f:
            json.dump(self.users, f, indent=4)

    def register(self, username, password):
        if username in self.users:
            raise AuthenticationError("User already exists.")
        
        # Complexity check
        if len(password) < 12 or not any(c.isupper() for c in password) or not any(c.isdigit() for c in password):
            raise AuthenticationError("Password does not meet complexity requirements.")

        salt = os.urandom(32)
        key = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000)
        
        self.users[username] = {
            "salt": salt.hex(),
            "hash": key.hex(),
            "failures": 0,
            "lockout_until": 0
        }
        self._save_db()

    def authenticate(self, username, password):
        user = self.users.get(username)
        if not user:
            raise AuthenticationError("Invalid credentials.")

        if time.time() < user["lockout_until"]:
            raise AccountLockedError("Account is temporarily locked.")

        salt = bytes.fromhex(user["salt"])
        stored_hash = bytes.fromhex(user["hash"])
        new_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000)

        if hmac.compare_digest(stored_hash, new_hash):
            user["failures"] = 0
            self._save_db()
            return True
        else:
            user["failures"] += 1
            if user["failures"] >= self.lockout_threshold:
                user["lockout_until"] = time.time() + self.lockout_duration
            self._save_db()
            raise AuthenticationError("Invalid credentials.")

class CertificateAuthenticator:
    def __init__(self):
        # Generate Internal CA 
        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, u"SecureSuite CA")])
        self.revocation_list = set()

    def issue_certificate(self, common_name):
        user_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        
        now = datetime.now(timezone.utc)
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            self.ca_name
        ).public_key(
            user_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            now
        ).not_valid_after(
            now + timedelta(days=365)
        ).sign(self.ca_key, hashes.SHA256(), default_backend())

        return cert, user_key

    def verify_certificate(self, cert):
        now = datetime.now(timezone.utc)
        try:
            if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
                raise AuthenticationError("Certificate is outside valid time range.")
        except AttributeError:
            if not (cert.not_valid_before <= datetime.utcnow() <= cert.not_valid_after):
                raise AuthenticationError("Certificate expired or not yet valid.")

        if cert.serial_number in self.revocation_list:
            raise AuthenticationError("Certificate has been revoked.")

        try:
            self.ca_key.public_key().verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm,
            )
            return True
        except Exception:
            raise AuthenticationError("CA signature verification failed.")

class SessionTokenManager:
    def __init__(self, secret_key):
        self.secret_key = secret_key
        self.revoked_tokens = set()

    def create_token(self, username):
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": username,
            "iat": int(time.time()),
            "exp": int(time.time()) + 3600,
            "jti": secrets.token_hex(16)
        }
        
        base = f"{json.dumps(header)}.{json.dumps(payload)}"
        signature = hmac.new(self.secret_key, base.encode(), hashlib.sha256).hexdigest()
        return f"{base}.{signature}"

    def verify_token(self, token):
        try:
            parts = token.split('.')
            header_raw, payload_raw, signature = parts[0], parts[1], parts[2]
            
            expected = hmac.new(self.secret_key, f"{header_raw}.{payload_raw}".encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, signature):
                return False

            payload = json.loads(payload_raw)
            if time.time() > payload["exp"] or payload["jti"] in self.revoked_tokens:
                return False
                
            return payload["sub"]
        except Exception:
            return False






def run_demo():
    print("--- 1. Password Authentication Demo ---")
    pass_auth = PasswordAuthenticator("demo_users.json")
    username = "Salma_Dev"
    password = "SecurePassword2026!"
    
    try:
        pass_auth.register(username, password)
        print(f"[Success] Registered user: {username}")
    except Exception as e:
        print(f"[Info] {e}")

    if pass_auth.authenticate(username, password):
        print("[Success] Login successful!")

    print("\n--- 2. Certificate Authentication Demo ---")
    cert_auth = CertificateAuthenticator()
    
    user_cert, user_private_key = cert_auth.issue_certificate(username)
    print(f"[Success] Certificate issued for {username}")
    print(f"Serial Number: {user_cert.serial_number}")

    if cert_auth.verify_certificate(user_cert):
        print("[Success] Certificate is valid and signed by Internal CA.")

    print("\n--- 3. Session Token Demo ---")
    secret_key = b'static_secret_key_for_demo_12345'
    session_manager = SessionTokenManager(secret_key)
    
    token = session_manager.create_token(username)
    print(f"Generated JWT-like Token: {token[:40]}...")

    authenticated_user = session_manager.verify_token(token)
    if authenticated_user:
        print(f"[Success] Token valid. Identity: {authenticated_user}")
    
    print("\n--- 4. Security Edge Case: Failed Login ---")
    try:
        pass_auth.authenticate(username, "WrongPassword123")
    except Exception as e:
        print(f"[Expected Error] {e}")

if __name__ == "__main__":
    run_demo()