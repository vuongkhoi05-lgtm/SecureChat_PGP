
"""
Digital Signature Module
Student ID: 5280123
Algorithm: RSA-2048 + SHA256 + PSS
"""

from src.rsa_handler import (
    generate_rsa_keys,
    rsa_sign,
    rsa_verify
)


def create_signature(message, private_key):
    """Create digital signature."""
    return rsa_sign(message, private_key)


def verify_signature(message, signature, public_key):
    """Verify digital signature."""
    return rsa_verify(message, signature, public_key)


def main():
    print("=" * 60)
    print("       KIEM THU DIGITAL SIGNATURE")
    print("=" * 60)

    message = "SecureChat PGP - MSSV 5280123"

    # Generate RSA keys
    private_key, public_key = generate_rsa_keys()

    print("\n[1] GENERATE RSA KEYS: PASS")

    # Create signature
    signature = create_signature(message, private_key)

    print("[2] CREATE SIGNATURE: PASS")
    print("Signature length:", len(signature), "bytes")

    # Verify original message
    result1 = verify_signature(
        message,
        signature,
        public_key
    )

    print("[3] VERIFY ORIGINAL MESSAGE:",
          "PASS" if result1 else "FAIL")

    # Modify message
    result2 = verify_signature(
        message + " MODIFIED",
        signature,
        public_key
    )

    print("[4] VERIFY MODIFIED MESSAGE:",
          "PASS" if not result2 else "FAIL")

    # Wrong key test
    wrong_private, wrong_public = generate_rsa_keys()

    result3 = verify_signature(
        message,
        signature,
        wrong_public
    )

    print("[5] VERIFY WRONG PUBLIC KEY:",
          "PASS" if not result3 else "FAIL")

    # Final result
    if result1 and not result2 and not result3:
        print("\n" + "=" * 60)
        print("[PASS] ALL SIGNATURE TESTS")
        print("=" * 60)
    else:
        print("\n[FAIL] SIGNATURE TESTS")


if __name__ == "__main__":
    main()
