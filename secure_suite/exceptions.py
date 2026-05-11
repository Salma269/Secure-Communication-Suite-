"""

Custom exception hierarchy for our project. 
All exceptions inherit from SCSError, allowing callers to catch

"""



class SCSError(Exception):
    """Base exception for all Secure Communication Suite errors."""


# ── Block Cipher ──────────────────────────────────────────────────────────────

class InvalidKeyLengthError(SCSError):
    """Raised when an AES key is not exactly 32 bytes (256 bits)."""


class DecryptionError(SCSError):
    """Raised when AES decryption or unpadding fails (bad key / corrupted data)."""


class InvalidCiphertextError(SCSError):
    """Raised when ciphertext is too short to contain a valid IV + data."""


# ── Public Key ────────────────────────────────────────────────────────────────

class RSAEncryptionError(SCSError):
    """Raised when RSA encryption fails (e.g. data too large for key size)."""


class RSADecryptionError(SCSError):
    """Raised when RSA decryption fails (wrong key or corrupted ciphertext)."""


class SignatureVerificationError(SCSError):
    """Raised when an RSA digital signature does not verify correctly."""


class KeyImportError(SCSError):
    """Raised when a PEM-encoded key cannot be parsed."""


# ── Hashing ───────────────────────────────────────────────────────────────────

class HashVerificationError(SCSError):
    """Raised when a hash or HMAC does not match the expected value."""


class FileHashError(SCSError):
    """Raised when a file cannot be read during a hashing operation."""


# ── Key Management ────────────────────────────────────────────────────────────

class KeystoreError(SCSError):
    """Raised when the keystore file cannot be read, written, or decrypted."""


class KeyNotFoundError(SCSError):
    """Raised when a requested key alias does not exist in the keystore."""


class KeyAliasExistsError(SCSError):
    """Raised when attempting to store a key under an alias that already exists."""


class KeyRotationError(SCSError):
    """Raised when a key rotation operation fails."""


class KeyDistributionError(SCSError):
    """Raised when secure key distribution packaging fails."""


class KeyExpiredError(SCSError):
    """Raised when a retrieved key has passed its expiry date."""


# ── Authentication ────────────────────────────────────────────────────────────

class UserAlreadyExistsError(SCSError):
    """Raised when registering a username that is already taken."""


class UserNotFoundError(SCSError):
    """Raised when authenticating or looking up a user that does not exist."""


class AuthenticationFailedError(SCSError):
    """Raised when password verification fails."""


class AccountLockedError(SCSError):
    """Raised when an account is temporarily locked due to repeated failed attempts."""


class CertificateError(SCSError):
    """Raised when a certificate cannot be generated or is structurally invalid."""


class CertificateExpiredError(SCSError):
    """Raised when a certificate is outside its validity window."""


class CertificateRevokedError(SCSError):
    """Raised when a certificate has been revoked."""


class SessionTokenError(SCSError):
    """Raised when a session token is invalid, expired, or cannot be verified."""


class WeakPasswordError(SCSError):
    """Raised when a supplied password does not meet complexity requirements."""