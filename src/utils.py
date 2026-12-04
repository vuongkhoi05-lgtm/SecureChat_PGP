
"""
SecureChat PGP - Utility Module
MSSV: 5280123
"""

import os
import json
import base64
import hashlib
import zlib


# ==========================================
# 1. BASE64 ENCODING
# ==========================================

def encode_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode_base64(data: str) -> bytes:
    return base64.b64decode(data, validate=True)


# ==========================================
# 2. JSON PACKET
# ==========================================

def serialize_packet(packet: dict) -> bytes:
    return json.dumps(
        packet,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")


def deserialize_packet(data: bytes) -> dict:
    packet = json.loads(data.decode("utf-8"))

    if not isinstance(packet, dict):
        raise ValueError("Invalid PGP packet")

    return packet


# ==========================================
# 3. SAVE PGP FILE
# ==========================================

def save_pgp_file(packet: dict, filepath: str):
    data = serialize_packet(packet)

    with open(filepath, "wb") as file:
        file.write(data)


# ==========================================
# 4. LOAD PGP FILE
# ==========================================

def load_pgp_file(filepath: str) -> dict:

    with open(filepath, "rb") as file:
        data = file.read()

    return deserialize_packet(data)


# ==========================================
# 5. SHA256
# ==========================================

def calculate_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def calculate_file_sha256(filepath: str) -> str:

    sha256 = hashlib.sha256()

    with open(filepath, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


# ==========================================
# 6. COMPRESSION
# ==========================================

def compress_data(data: bytes) -> bytes:
    return zlib.compress(data)


def decompress_data(data: bytes) -> bytes:
    return zlib.decompress(data)


# ==========================================
# 7. CREATE DIRECTORY
# ==========================================

def ensure_directory(path: str):
    os.makedirs(path, exist_ok=True)


# ==========================================
# 8. TEST
# ==========================================

if __name__ == "__main__":

    print("=" * 55)
    print("SECURECHAT PGP - UTILS TEST")
    print("=" * 55)

    message = b"SecureChat PGP - MSSV 5280123"

    # Base64
    encoded = encode_base64(message)
    decoded = decode_base64(encoded)

    print(
        "BASE64 TEST:",
        "PASS" if decoded == message else "FAIL"
    )

    # JSON
    packet = {
        "message": encoded,
        "version": 1
    }

    serialized = serialize_packet(packet)
    restored = deserialize_packet(serialized)

    print(
        "JSON TEST:",
        "PASS" if restored == packet else "FAIL"
    )

    # SHA256
    digest = calculate_sha256(message)

    print("SHA256:", digest)

    # Compression
    compressed = compress_data(message)
    decompressed = decompress_data(compressed)

    print(
        "ZLIB TEST:",
        "PASS" if decompressed == message else "FAIL"
    )

    print("=" * 55)
