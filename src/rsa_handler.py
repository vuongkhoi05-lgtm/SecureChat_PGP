
"""
RSA-2048 Handler
Student ID: 5280123
Algorithm: RSA-2048, OAEP, PSS
"""

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature


# ==========================================
# 1. GENERATE RSA KEY PAIR
# ==========================================

def generate_rsa_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    return private_key, public_key


# ==========================================
# 2. RSA ENCRYPT
# ==========================================

def rsa_encrypt(message, public_key):
    if isinstance(message, str):
        message = message.encode("utf-8")

    ciphertext = public_key.encrypt(
        message,
        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return ciphertext


# ==========================================
# 3. RSA DECRYPT
# ==========================================


def rsa_decrypt(ciphertext, private_key):
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Trả về bytes để hỗ trợ khóa AES nhị phân
    return plaintext



# ==========================================
# 4. RSA DIGITAL SIGNATURE
# ==========================================

def rsa_sign(message, private_key):
    if isinstance(message, str):
        message = message.encode("utf-8")

    signature = private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    return signature


# ==========================================
# 5. VERIFY DIGITAL SIGNATURE
# ==========================================

def rsa_verify(message, signature, public_key):
    if isinstance(message, str):
        message = message.encode("utf-8")

    try:
        public_key.verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True

    except InvalidSignature:
        return False


# ==========================================
# 6. EXPORT RSA KEYS
# ==========================================

def export_private_key(private_key, password=None):
    encryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )

    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption
    )


def export_public_key(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


# ==========================================
# 7. RSA TEST
# ==========================================

def main():

    print("=" * 60)
    print("          KIEM THU RSA-2048")
    print("=" * 60)

    message = "SecureChat PGP - MSSV 5280123"

    # Generate keys
    private_key, public_key = generate_rsa_keys()

    print("\n[1] RSA KEY GENERATION: PASS")
    print("Key size:", private_key.key_size)

    # Encryption
    ciphertext = rsa_encrypt(message, public_key)

    print("\n[2] RSA ENCRYPTION: PASS")
    print("Ciphertext length:", len(ciphertext))

    # Decryption
    recovered = rsa_decrypt(ciphertext, private_key)

    print("\n[3] RSA DECRYPTION:",
          "PASS" if recovered.decode("utf-8") == message else "FAIL" 
    )
    # Digital signature
    signature = rsa_sign(message, private_key)

    print("\n[4] RSA SIGNATURE: PASS")
    print("Signature length:", len(signature))

    # Verify signature
    result = rsa_verify(message, signature, public_key)

    print("\n[5] SIGNATURE VERIFICATION:",
          "PASS" if result else "FAIL")

    # Test modified message
    modified = rsa_verify(
        message + " MODIFIED",
        signature,
        public_key
    )

    print("\n[6] MODIFIED MESSAGE:",
          "PASS" if not modified else "FAIL")

  
    # Final result
    if recovered.decode("utf-8") == message and result and not modified:
        print("\n" + "=" * 60)
        print("[PASS] ALL RSA TESTS")
        print("=" * 60)
    else:
        print("\n[FAIL] RSA TESTS")


if __name__ == "__main__":
    main()
