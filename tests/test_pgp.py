
import copy
import base64
import hashlib
import unittest

from src.rsa_handler import generate_rsa_keys
from src.pgp_handler import encrypt_sign, decrypt_verify


class TestPGPIntegration(unittest.TestCase):

    def setUp(self):
        # Tạo khóa RSA cho người gửi A và người nhận B
        self.sender_private, self.sender_public = generate_rsa_keys()
        self.receiver_private, self.receiver_public = generate_rsa_keys()

        self.message = "Xin chào! Đây là tin nhắn bảo mật PGP."

        self.original_hash = hashlib.sha256(
            self.message.encode("utf-8")
        ).hexdigest()

        self.packet = encrypt_sign(
            self.message,
            self.sender_private,
            self.receiver_public
        )

    def test_01_valid_message(self):
        """Kiểm tra giải mã và xác minh tin nhắn hợp lệ."""

        result = decrypt_verify(
            self.packet,
            self.receiver_private,
            self.sender_public
        )

        self.assertEqual(result["status"], "VALID")
        self.assertEqual(result["message"], self.message)
        self.assertEqual(result["sha256"], self.original_hash)

    def test_02_tampered_ciphertext(self):
        """Kiểm tra phát hiện ciphertext bị thay đổi."""

        tampered_packet = copy.deepcopy(self.packet)

        ciphertext = bytearray(
            base64.b64decode(tampered_packet["ciphertext"])
        )

        ciphertext[0] ^= 1

        tampered_packet["ciphertext"] = base64.b64encode(
            bytes(ciphertext)
        ).decode("ascii")

        result = decrypt_verify(
            tampered_packet,
            self.receiver_private,
            self.sender_public
        )

        self.assertEqual(result["status"], "INVALID")
        self.assertIsNone(result["message"])

    def test_03_wrong_receiver_private_key(self):
        """Kiểm tra khóa riêng người nhận không chính xác."""

        wrong_receiver_private, _ = generate_rsa_keys()

        result = decrypt_verify(
            self.packet,
            wrong_receiver_private,
            self.sender_public
        )

        self.assertEqual(result["status"], "INVALID")
        self.assertIsNone(result["message"])

    def test_04_wrong_sender_public_key(self):
        """Kiểm tra chữ ký với khóa công khai người gửi sai."""

        _, wrong_sender_public = generate_rsa_keys()

        result = decrypt_verify(
            self.packet,
            self.receiver_private,
            wrong_sender_public
        )

        self.assertEqual(result["status"], "INVALID")
        self.assertIsNone(result["message"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
