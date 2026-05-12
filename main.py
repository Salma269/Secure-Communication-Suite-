"""
main.py
=======
Entry point for the Secure Communication Suite.

Run with:
    python main.py
"""

import os
import sys
from secure_suite.internet_services import SecureCommunicationSuite
from secure_suite.exceptions import (
    AuthenticationFailedError,
    KeyNotFoundError,
    SCSError,
)

# ── File paths ─────────────────────────────────────────────────────────────────
KEYSTORE_PATH   = "scs_keystore.enc"
USERS_DB_PATH   = "scs_users.json"
MASTER_PASSWORD = "MasterSCS_Password!2026"

# In-memory message buffer — stores the last sent envelope for the demo
_message_buffer: dict | None = None


# ── UI helpers ─────────────────────────────────────────────────────────────────

def print_header() -> None:
    print()
    print("=" * 62)
    print("        Welcome to the Secure Communication Suite        ")
    print("=" * 62)

def print_menu(current_user: str | None) -> None:
    print()
    print("-" * 62)
    if current_user:
        print(f"  Logged in as: {current_user}")
    else:
        print("  Not logged in.")
    print("-" * 62)
    print("  1. Register a new user")
    print("  2. Login")
    print("  3. Send a Secure Message")
    print("  4. Read incoming Secure Message")
    print("  5. Encrypt / Decrypt a message (AES demo)")
    print("  6. View System Status")
    if current_user:
        print("  7. Logout")
    print("  0. Exit")
    print()

def ok(msg: str)  -> None: print(f"  [OK]    {msg}")
def err(msg: str) -> None: print(f"  [ERROR] {msg}")
def info(msg: str)-> None: print(f"  [INFO]  {msg}")


# ── Handler functions ──────────────────────────────────────────────────────────

def handle_register(suite: SecureCommunicationSuite) -> None:
    username = input("  New username : ").strip()
    password = input("  Password     : ").strip()
    if not username or not password:
        err("Username and password cannot be empty.")
        return
    try:
        suite.setup_user(username, password)
        ok(f"User '{username}' registered — RSA keypair & certificate generated.")
    except Exception as e:
        err(f"Registration failed: {e}")


def handle_login(suite: SecureCommunicationSuite) -> tuple[str | None, str | None]:
    username = input("  Username : ").strip()
    password = input("  Password : ").strip()
    try:
        token = suite.login(username, password)
        ok(f"Logged in successfully as '{username}'.")
        return username, token
    except AuthenticationFailedError as e:
        err(f"Login failed: {e}")
    except Exception as e:
        err(f"Unexpected error: {e}")
    return None, None


def handle_send(suite: SecureCommunicationSuite, current_user: str) -> dict | None:
    recipient = input("  Recipient username : ").strip()
    message   = input("  Your message       : ").strip().encode("utf-8")
    try:
        recipient_pub = suite.get_user_public_key(recipient)
        envelope = suite.send_secure_message(current_user, recipient, message, recipient_pub)
        print()
        print("  ┌─ Message Encrypted ─────────────────────────────────┐")
        print(f"  │  To           : {envelope['to']}")
        print(f"  │  Subject hash : {envelope['subject_hash'][:32]}...")
        print(f"  │  Payload size : {len(envelope['envelope_json'])} bytes")
        print(f"  │  Timestamp    : {envelope['timestamp']}")
        print("  └─────────────────────────────────────────────────────┘")
        info("Message stored in demo buffer — recipient can read it with option 4.")
        return envelope
    except KeyNotFoundError:
        err(f"User '{recipient}' not found. Make sure they have registered first.")
    except Exception as e:
        err(f"Failed to send: {e}")
    return None


def handle_read(suite: SecureCommunicationSuite,
                current_user: str,
                envelope: dict | None) -> None:
    if envelope is None:
        info("No message in the buffer. Ask someone to send you one (option 3) first.")
        return

    if envelope.get("to") != current_user:
        err(f"Buffer message is addressed to '{envelope.get('to')}', not you.")
        return

    try:
        sender_pub = suite.get_user_public_key(envelope["from"])
        my_priv    = suite.get_user_private_key(current_user)
        result     = suite.receive_secure_message(envelope, sender_pub, my_priv)
        print()
        print("  ┌─ Secure Message ─────────────────────────────────────┐")
        print(f"  │  From      : {result['from']}")
        print(f"  │  Timestamp : {result['timestamp']}")
        print(f"  │  Integrity : {'✓ Valid' if result['integrity_ok'] else '✗ FAILED'}")
        print(f"  │  Signature : {'✓ Valid' if result['signature_ok'] else '✗ FAILED'}")
        print(f"  │  Body      : {result['body'].decode('utf-8')}")
        print("  └──────────────────────────────────────────────────────┘")
    except Exception as e:
        err(f"Failed to decrypt message: {e}")


def handle_aes_demo(suite: SecureCommunicationSuite) -> None:
    plaintext = input("  Enter text to encrypt : ").strip().encode("utf-8")
    try:
        key  = suite.generate_session_key("demo-aes-key")
        blob = suite.encrypt_message(plaintext, key)
        digest = suite.compute_integrity_hash(blob)
        ok(f"Encrypted to {len(blob)} bytes (AES-256-CBC).")
        ok(f"SHA-256 integrity digest: {digest[:32]}...")

        decrypted = suite.decrypt_message(blob, key)
        valid     = suite.verify_integrity(blob, digest)
        ok(f"Decrypted successfully → '{decrypted.decode('utf-8')}'")
        ok(f"Integrity check: {'Passed ✓' if valid else 'FAILED ✗'}")
    except Exception as e:
        err(f"AES demo failed: {e}")
    finally:
        # Cleanup the demo key so it can be regenerated next time
        try:
            suite.key_manager.delete_key("demo-aes-key")
        except Exception:
            pass


def handle_status(suite: SecureCommunicationSuite) -> None:
    status = suite.system_status()
    print()
    print("  ┌─ System Status ──────────────────────────────────────┐")
    print(f"  │  Modules  : {', '.join(status['modules_loaded'])}")
    print(f"  │  CA       : {status['ca_cert_subject']}")
    print(f"  │  Keys (#) : {len(status['keystore_keys'])}")
    for alias in status["keystore_keys"]:
        print(f"  │    • {alias}")
    print("  └──────────────────────────────────────────────────────┘")


def handle_logout(suite: SecureCommunicationSuite,
                  current_user: str,
                  current_token: str) -> tuple[None, None]:
    try:
        suite.logout(current_token)
        ok(f"'{current_user}' has been logged out. Session token revoked.")
    except Exception as e:
        err(f"Logout error: {e}")
    return None, None


# ── Main loop ──────────────────────────────────────────────────────────────────

def main() -> None:
    print_header()
    print("  Initializing security environment...")

    try:
        suite = SecureCommunicationSuite(KEYSTORE_PATH, MASTER_PASSWORD, USERS_DB_PATH)
    except Exception as e:
        err(f"Failed to initialize the suite: {e}")
        sys.exit(1)

    ok("Suite initialized successfully.\n")

    current_user:  str | None  = None
    current_token: str | None  = None
    message_buffer: dict | None = None

    while True:
        print_menu(current_user)
        choice = input("  Select an option: ").strip()

        if choice == "1":
            handle_register(suite)

        elif choice == "2":
            if current_user:
                info("Already logged in. Please logout (option 7) first.")
            else:
                current_user, current_token = handle_login(suite)

        elif choice == "3":
            if not current_user:
                err("You must be logged in to send a message.")
            else:
                result = handle_send(suite, current_user)
                if result:
                    message_buffer = result

        elif choice == "4":
            if not current_user:
                err("You must be logged in to read messages.")
            else:
                handle_read(suite, current_user, message_buffer)

        elif choice == "5":
            handle_aes_demo(suite)

        elif choice == "6":
            handle_status(suite)

        elif choice == "7" and current_user:
            current_user, current_token = handle_logout(suite, current_user, current_token)

        elif choice == "0":
            print()
            print("  Exiting Secure Communication Suite. Goodbye!")
            break

        else:
            info("Invalid choice — please enter a number from the menu.")


if __name__ == "__main__":
    main()
