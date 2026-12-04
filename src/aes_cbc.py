
"""
AES-128 CBC MODE - FROM SCRATCH
MSSV: 5280123
Ma de: LE - AES-128 CBC

Chuc nang:
- Sinh IV ngau nhien 16 bytes
- PKCS#7 Padding
- CBC Encryption
- CBC Decryption

Su dung AES core tu file aes_core.py
"""

import secrets

from src.aes_core import (
    aes_encrypt_block,
    aes_decrypt_block
)

BLOCK_SIZE = 16


# =====================================================
# 1. PKCS#7 PADDING
# =====================================================

def pkcs7_pad(data):
    """
    Them padding de du lieu chia het cho 16 bytes.

    Neu du lieu da chia het cho 16,
    van them mot block padding day du.
    """

    padding_length = BLOCK_SIZE - (
        len(data) % BLOCK_SIZE
    )

    padding = bytes([padding_length]) * padding_length

    return data + padding


# =====================================================
# 2. PKCS#7 UNPADDING
# =====================================================

def pkcs7_unpad(data):
    """
    Loai bo PKCS#7 Padding.
    Kiem tra padding truoc khi xoa.
    """

    if not data or len(data) % BLOCK_SIZE != 0:
        raise ValueError("Du lieu padding khong hop le")

    padding_length = data[-1]

    if padding_length < 1 or padding_length > BLOCK_SIZE:
        raise ValueError("PKCS#7 Padding khong hop le")

    padding = data[-padding_length:]

    if padding != bytes([padding_length]) * padding_length:
        raise ValueError("PKCS#7 Padding bi sai")

    return data[:-padding_length]


# =====================================================
# 3. XOR HAI BLOCK
# =====================================================

def xor_blocks(block1, block2):
    """XOR hai block 16 bytes."""

    if len(block1) != BLOCK_SIZE or len(block2) != BLOCK_SIZE:
        raise ValueError("Moi block phai co 16 bytes")

    return bytes(
        a ^ b
        for a, b in zip(block1, block2)
    )


# =====================================================
# 4. AES-128 CBC ENCRYPTION
# =====================================================

def aes_cbc_encrypt(plaintext, key, iv=None):
    """
    Ma hoa du lieu bang AES-128 CBC.

    plaintext: Du lieu goc
    key: Khoa AES 16 bytes
    iv: Vector khoi tao 16 bytes

    Tra ve:
    (ciphertext, iv)
    """

    if len(key) != BLOCK_SIZE:
        raise ValueError("AES-128 key phai co 16 bytes")

    # Sinh IV ngau nhien neu chua cung cap
    if iv is None:
        iv = secrets.token_bytes(BLOCK_SIZE)

    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV phai co 16 bytes")

    # Them PKCS#7 Padding
    padded_data = pkcs7_pad(plaintext)

    ciphertext = bytearray()

    previous_block = iv

    # Xu ly tung block 16 bytes
    for offset in range(0, len(padded_data), BLOCK_SIZE):

        block = padded_data[
            offset:offset + BLOCK_SIZE
        ]

        # CBC: XOR plaintext voi block truoc
        mixed_block = xor_blocks(
            block,
            previous_block
        )

        # Ma hoa block bang AES-128
        encrypted_block = aes_encrypt_block(
            mixed_block,
            key
        )

        ciphertext.extend(encrypted_block)

        previous_block = encrypted_block

    return bytes(ciphertext), iv


# =====================================================
# 5. AES-128 CBC DECRYPTION
# =====================================================

def aes_cbc_decrypt(ciphertext, key, iv):
    """
    Giai ma du lieu bang AES-128 CBC.
    """

    if len(key) != BLOCK_SIZE:
        raise ValueError("AES-128 key phai co 16 bytes")

    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV phai co 16 bytes")

    if not ciphertext or len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Ciphertext khong hop le")

    plaintext = bytearray()

    previous_block = iv

    # Xu ly tung block
    for offset in range(0, len(ciphertext), BLOCK_SIZE):

        encrypted_block = ciphertext[
            offset:offset + BLOCK_SIZE
        ]

        # AES giai ma
        decrypted_block = aes_decrypt_block(
            encrypted_block,
            key
        )

        # CBC: XOR voi block truoc
        original_block = xor_blocks(
            decrypted_block,
            previous_block
        )

        plaintext.extend(original_block)

        previous_block = encrypted_block

    # Loai bo PKCS#7 Padding
    return pkcs7_unpad(bytes(plaintext))


# =====================================================
# 6. KIEM THU CBC
# =====================================================

if __name__ == "__main__":

    key = secrets.token_bytes(16)

    message = (
        "Xin chao! Day la tin nhan bao mat "
        "su dung AES-128 CBC. "
        "MSSV: 5280123. "
        * 20
    ).encode("utf-8")

    print("=" * 60)
    print("KIEM THU AES-128 CBC")
    print("=" * 60)

    ciphertext, iv = aes_cbc_encrypt(
        message,
        key
    )

    print("Do dai plaintext :", len(message))
    print("Do dai ciphertext:", len(ciphertext))
    print("Khoa AES (hex)   :", key.hex())
    print("IV (hex)         :", iv.hex())

    recovered = aes_cbc_decrypt(
        ciphertext,
        key,
        iv
    )

    print("Do dai giai ma   :", len(recovered))

    if recovered == message:
        print("[PASS] CBC ENCRYPTION")
        print("[PASS] CBC DECRYPTION")
    else:
        print("[FAIL] CBC")

    print("=" * 60)