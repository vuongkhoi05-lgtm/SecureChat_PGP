
import base64
import hashlib
import hmac
import json
import os
import zlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from src.aes_cbc import aes_cbc_encrypt, aes_cbc_decrypt


def encrypt_sign(message, sender_private_key, receiver_public_key):
    """Ký, nén và mã hóa thông điệp theo mô hình PGP."""

    if isinstance(message, str):
        message = message.encode("utf-8")

    # 1. Tính SHA-256 và ký bằng khóa riêng người gửi
    digest = hashlib.sha256(message).digest()

    signature = sender_private_key.sign(
        digest,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        Prehashed(hashes.SHA256())
    )

    # 2. Đóng gói thông điệp và chữ ký
    payload = {
        "message": base64.b64encode(message).decode("ascii"),
        "signature": base64.b64encode(signature).decode("ascii")
    }

    compressed = zlib.compress(
        json.dumps(payload).encode("utf-8")
    )

    # 3. Tạo khóa AES-128 ngẫu nhiên
    aes_key = os.urandom(16)

    # 4. Mã hóa dữ liệu bằng AES-CBC tự cài đặt
    ciphertext, iv = aes_cbc_encrypt(compressed, aes_key)

    # 5. Tạo khóa HMAC từ khóa AES
    mac_key = hmac.new(
        aes_key,
        b"SecureChat-PGP-HMAC",
        hashlib.sha256
    ).digest()

    mac = hmac.new(
        mac_key,
        iv + ciphertext,
        hashlib.sha256
    ).digest()

    # 6. Mã hóa khóa AES bằng RSA-OAEP
    encrypted_key = receiver_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # 7. Đóng gói dữ liệu
    return {
        "version": 1,
        "encrypted_key": base64.b64encode(encrypted_key).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "mac": base64.b64encode(mac).decode("ascii")
    }


def decrypt_verify(packet, receiver_private_key, sender_public_key):
    """Giải mã, kiểm tra HMAC và xác minh chữ ký."""

    try:
        # 1. Giải mã khóa AES bằng RSA
        encrypted_key = base64.b64decode(
            packet["encrypted_key"],
            validate=True
        )

        aes_key = receiver_private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        if len(aes_key) != 16:
            return {
                "status": "INVALID",
                "message": None,
                "reason": "Khóa AES không hợp lệ"
            }

        # 2. Đọc dữ liệu
        iv = base64.b64decode(packet["iv"], validate=True)
        ciphertext = base64.b64decode(
            packet["ciphertext"],
            validate=True
        )
        received_mac = base64.b64decode(
            packet["mac"],
            validate=True
        )

        # 3. Kiểm tra HMAC trước khi giải mã
        mac_key = hmac.new(
            aes_key,
            b"SecureChat-PGP-HMAC",
            hashlib.sha256
        ).digest()

        expected_mac = hmac.new(
            mac_key,
            iv + ciphertext,
            hashlib.sha256
        ).digest()

        if not hmac.compare_digest(received_mac, expected_mac):
            return {
                "status": "INVALID",
                "message": None,
                "reason": "Dữ liệu bị thay đổi hoặc HMAC không hợp lệ"
            }

        # 4. Giải mã AES-CBC tự cài đặt
        compressed = aes_cbc_decrypt(ciphertext, aes_key, iv)

        # 5. Giải nén
        raw_payload = zlib.decompress(compressed)
        payload = json.loads(raw_payload.decode("utf-8"))

        message = base64.b64decode(
            payload["message"],
            validate=True
        )
        signature = base64.b64decode(
            payload["signature"],
            validate=True
        )

        # 6. Tính lại SHA-256
        digest = hashlib.sha256(message).digest()

        # 7. Xác minh chữ ký bằng khóa công khai người gửi
        sender_public_key.verify(
            signature,
            digest,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            Prehashed(hashes.SHA256())
        )

        return {
            "status": "VALID",
            "message": message.decode("utf-8"),
            "sha256": digest.hex(),
            "reason": "Giải mã và xác minh chữ ký thành công"
        }

    except Exception:
        return {
            "status": "INVALID",
            "message": None,
            "reason": "Không thể giải mã hoặc xác minh dữ liệu"
        }
