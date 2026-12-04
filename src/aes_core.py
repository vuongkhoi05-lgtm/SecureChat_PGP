
"""
AES-128 CORE - IMPLEMENTED FROM SCRATCH
Student ID: 5280123

Components:
- KeyExpansion: 11 round keys
- SubBytes / InvSubBytes
- ShiftRows / InvShiftRows
- MixColumns / InvMixColumns
- AddRoundKey
- AES-128 Encryption / Decryption

No external AES library is used.
"""

BLOCK_SIZE = 16
KEY_SIZE = 16
ROUNDS = 10


# =====================================================
# 1. FINITE FIELD MULTIPLICATION
# =====================================================

def gf_mul(a, b):
    """Multiply two bytes in GF(2^8)."""
    result = 0

    for _ in range(8):
        if b & 1:
            result ^= a

        high_bit = a & 0x80
        a = (a << 1) & 0xFF

        if high_bit:
            a ^= 0x1B

        b >>= 1

    return result


def gf_pow(a, power):
    """Exponentiation in GF(2^8)."""
    result = 1

    while power:
        if power & 1:
            result = gf_mul(result, a)

        a = gf_mul(a, a)
        power >>= 1

    return result


def rotate_byte(value, shift):
    return (
        (value << shift) |
        (value >> (8 - shift))
    ) & 0xFF


# =====================================================
# 2. GENERATE S-BOX AND INVERSE S-BOX
# =====================================================

def create_sbox():
    sbox = [0] * 256

    for value in range(256):
        inverse = gf_pow(value, 254) if value else 0

        transformed = (
            inverse ^
            rotate_byte(inverse, 1) ^
            rotate_byte(inverse, 2) ^
            rotate_byte(inverse, 3) ^
            rotate_byte(inverse, 4) ^
            0x63
        )

        sbox[value] = transformed

    return sbox


SBOX = create_sbox()

INV_SBOX = [0] * 256

for i, value in enumerate(SBOX):
    INV_SBOX[value] = i


# =====================================================
# 3. KEY EXPANSION
# =====================================================

RCON = [
    0x00, 0x01, 0x02, 0x04, 0x08,
    0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
]


def key_expansion(key):
    """Generate 11 AES-128 round keys."""

    if len(key) != KEY_SIZE:
        raise ValueError("AES-128 key must be 16 bytes")

    expanded = list(key)

    for i in range(4, 44):
        temp = expanded[(i - 1) * 4:i * 4]

        if i % 4 == 0:
            # RotWord
            temp = temp[1:] + temp[:1]

            # SubWord
            temp = [SBOX[b] for b in temp]

            # XOR with Rcon
            temp[0] ^= RCON[i // 4]

        previous = expanded[(i - 4) * 4:(i - 3) * 4]

        new_word = [
            previous[j] ^ temp[j]
            for j in range(4)
        ]

        expanded.extend(new_word)

    round_keys = []

    for round_number in range(11):
        start = round_number * 16
        round_keys.append(
            bytes(expanded[start:start + 16])
        )

    return round_keys


# =====================================================
# 4. ADD ROUND KEY
# =====================================================

def add_round_key(state, round_key):
    for i in range(16):
        state[i] ^= round_key[i]


# =====================================================
# 5. SUB BYTES / INVERSE SUB BYTES
# =====================================================

def sub_bytes(state):
    for i in range(16):
        state[i] = SBOX[state[i]]


def inv_sub_bytes(state):
    for i in range(16):
        state[i] = INV_SBOX[state[i]]


# =====================================================
# 6. SHIFT ROWS / INVERSE SHIFT ROWS
# =====================================================

def shift_rows(state):
    old = state[:]

    for row in range(4):
        for col in range(4):
            state[row + 4 * col] = (
                old[row + 4 * ((col + row) % 4)]
            )


def inv_shift_rows(state):
    old = state[:]

    for row in range(4):
        for col in range(4):
            state[row + 4 * col] = (
                old[row + 4 * ((col - row) % 4)]
            )


# =====================================================
# 7. MIX COLUMNS / INVERSE MIX COLUMNS
# =====================================================

def mix_columns(state):
    for col in range(4):
        i = col * 4

        a0, a1, a2, a3 = state[i:i + 4]

        state[i] = (
            gf_mul(a0, 2) ^
            gf_mul(a1, 3) ^
            a2 ^ a3
        )

        state[i + 1] = (
            a0 ^
            gf_mul(a1, 2) ^
            gf_mul(a2, 3) ^
            a3
        )

        state[i + 2] = (
            a0 ^ a1 ^
            gf_mul(a2, 2) ^
            gf_mul(a3, 3)
        )

        state[i + 3] = (
            gf_mul(a0, 3) ^
            a1 ^ a2 ^
            gf_mul(a3, 2)
        )


def inv_mix_columns(state):
    for col in range(4):
        i = col * 4

        a0, a1, a2, a3 = state[i:i + 4]

        state[i] = (
            gf_mul(a0, 14) ^
            gf_mul(a1, 11) ^
            gf_mul(a2, 13) ^
            gf_mul(a3, 9)
        )

        state[i + 1] = (
            gf_mul(a0, 9) ^
            gf_mul(a1, 14) ^
            gf_mul(a2, 11) ^
            gf_mul(a3, 13)
        )

        state[i + 2] = (
            gf_mul(a0, 13) ^
            gf_mul(a1, 9) ^
            gf_mul(a2, 14) ^
            gf_mul(a3, 11)
        )

        state[i + 3] = (
            gf_mul(a0, 11) ^
            gf_mul(a1, 13) ^
            gf_mul(a2, 9) ^
            gf_mul(a3, 14)
        )


# =====================================================
# 8. AES-128 ENCRYPTION
# =====================================================

def aes_encrypt_block(block, key):
    """Encrypt one 16-byte block using AES-128."""

    if len(block) != BLOCK_SIZE:
        raise ValueError("Block must be exactly 16 bytes")

    round_keys = key_expansion(key)
    state = list(block)

    # Initial round
    add_round_key(state, round_keys[0])

    # Rounds 1 to 9
    for round_number in range(1, ROUNDS):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[round_number])

    # Final round
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_keys[10])

    return bytes(state)


# =====================================================
# 9. AES-128 DECRYPTION
# =====================================================

def aes_decrypt_block(block, key):
    """Decrypt one 16-byte block using AES-128."""

    if len(block) != BLOCK_SIZE:
        raise ValueError("Block must be exactly 16 bytes")

    round_keys = key_expansion(key)
    state = list(block)

    # Initial inverse round
    add_round_key(state, round_keys[10])

    # Rounds 9 to 1
    for round_number in range(9, 0, -1):
        inv_shift_rows(state)
        inv_sub_bytes(state)
        add_round_key(state, round_keys[round_number])
        inv_mix_columns(state)

    # Final inverse round
    inv_shift_rows(state)
    inv_sub_bytes(state)
    add_round_key(state, round_keys[0])

    return bytes(state)


# =====================================================
# 10. BASIC SELF TEST
# =====================================================

if __name__ == "__main__":

    key = bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f"
    )

    plaintext = bytes.fromhex(
        "00112233445566778899aabbccddeeff"
    )

    expected = bytes.fromhex(
        "69c4e0d86a7b0430d8cdb78070b4c55a"
    )

    encrypted = aes_encrypt_block(plaintext, key)
    decrypted = aes_decrypt_block(encrypted, key)

    print("AES-128 FROM SCRATCH TEST")
    print("Expected :", expected.hex())
    print("Encrypted:", encrypted.hex())
    print("Decrypted:", decrypted.hex())

    assert encrypted == expected
    assert decrypted == plaintext
    assert len(key_expansion(key)) == 11

    print("KEY EXPANSION: PASS")
    print("AES ENCRYPTION: PASS")
    print("AES DECRYPTION: PASS")
    print("ALL AES CORE TESTS PASSED")
