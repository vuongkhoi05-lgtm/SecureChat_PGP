
"""
Integrity Module - HMAC-SHA256
Student ID: 5280123
Project: SecureChat_PGP
"""

import hmac
import hashlib
import secrets


def generate_hmac(message: bytes, secret_key: bytes) -> str:
    """
    Generate HMAC-SHA256 for a message.
    """

    if not isinstance(message, bytes):
        raise TypeError("Message must be bytes")

    if not isinstance(secret_key, bytes):
        raise TypeError("Secret key must be bytes")

    if not secret_key:
        raise ValueError("Secret key cannot be empty")

    digest = hmac.new(
        secret_key,
        message,
        hashlib.sha256
    )

    return digest.hexdigest()


def verify_hmac(
    message: bytes,
    secret_key: bytes,
    received_hmac: str
) -> bool:
    """
    Verify HMAC-SHA256.
    Uses constant-time comparison.
    """

    if not isinstance(received_hmac, str):
        return False

    expected_hmac = generate_hmac(
        message,
        secret_key
    )

    return hmac.compare_digest(
        expected_hmac,
        received_hmac
    )


def generate_secret_key(length: int = 32) -> bytes:
    """
    Generate a secure random HMAC key.
    """

    if length < 16:
        raise ValueError("Key length must be at least 16 bytes")

    return secrets.token_bytes(length)


if __name__ == "__main__":

    print("=" * 55)
    print("KIEM THU HMAC-SHA256")
    print("=" * 55)

    key = generate_secret_key()
    message = b"SecureChat PGP - MSSV 5280123"

    signature = generate_hmac(message, key)

    print("Original message:", message.decode())
    print("HMAC-SHA256:", signature)

    # Test 1: Original message
    result1 = verify_hmac(message, key, signature)

    print("\nTest 1 - Original message:",
          "PASS" if result1 else "FAIL")

    # Test 2: Modified message
    modified_message = b"Modified message"

    result2 = verify_hmac(
        modified_message,
        key,
        signature
    )

    print("Test 2 - Modified message:",
          "PASS" if not result2 else "FAIL")

    # Test 3: Wrong key
    wrong_key = generate_secret_key()

    result3 = verify_hmac(
        message,
        wrong_key,
        signature
    )

    print("Test 3 - Wrong key:",
          "PASS" if not result3 else "FAIL")

    print("\n" + "=" * 55)

    if result1 and not result2 and not result3:
        print("[PASS] ALL HMAC TESTS")
    else:
        print("[FAIL] HMAC TEST")
