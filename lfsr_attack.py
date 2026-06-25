#!/usr/bin/env python3
"""
Recover an LFSR keystream from a PNG file encrypted with XOR stream encryption
using a known-plaintext attack on the PNG signature and the Berlekamp–Massey
algorithm.
"""

# ── 1. Known plaintext: PNG magic header (8 bytes) ──────────────────────────
PNG_MAGIC = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])

# ── 2. Load ciphertext ───────────────────────────────────────────────────────
with open("challenge.png.encrypt", "rb") as f:
    ciphertext = f.read()

# ── 3. Recover keystream bytes from known plaintext ──────────────────────────
keystream_bytes = bytes([c ^ p for c, p in zip(ciphertext, PNG_MAGIC)])
print(f"[*] Ciphertext length : {len(ciphertext)} bytes")
print(f"[*] Recovered keystream (hex): {keystream_bytes.hex()}")

# Convert to a bit stream (MSB first)
def bytes_to_bits(b):
    bits = []
    for byte in b:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits

keystream_bits = bytes_to_bits(keystream_bytes)
print(f"[*] Keystream bits ({len(keystream_bits)}): {keystream_bits}")

# ── 4. Berlekamp-Massey — recover LFSR length & feedback polynomial ──────────
def berlekamp_massey(s):
    """Returns the shortest LFSR (as list of coefficients) that generates s."""
    n = len(s)
    C, B = [1], [1]
    L, m, b = 0, 1, 1
    for i in range(n):
        d = s[i]
        for j in range(1, L + 1):
            if j < len(C):
                d ^= C[j] & s[i - j]
        d &= 1
        if d == 0:
            m += 1
        elif 2 * L <= i:
            T = C[:]
            coef = pow(b, -1, 2)  # inverse mod 2 = 1
            while len(C) < len(B) + m:
                C.append(0)
            for j in range(len(B)):
                C[j + m] ^= (d * coef * B[j]) % 2
            L, B, b, m = i + 1 - L, T, d, 1
        else:
            while len(C) < len(B) + m:
                C.append(0)
            for j in range(len(B)):
                C[j + m] ^= d * B[j] % 2
            m += 1
    return C, L

C, L = berlekamp_massey(keystream_bits)
print(f"\n[*] LFSR length (L)          : {L}")
print(f"[*] Feedback polynomial (C)  : {C}")

# ── 5. Reconstruct full keystream using the LFSR ─────────────────────────────
# Initial state = first L bits of the known keystream
state = keystream_bits[:L]

def lfsr_next_bit(state, C):
    """Compute the next LFSR output bit."""
    bit = 0
    for j in range(1, len(C)):
        if C[j]:
            bit ^= state[-j]  # feedback from position j
    return bit & 1

full_keystream_bits = list(state)
for _ in range(len(ciphertext) * 8 - L):
    nxt = lfsr_next_bit(full_keystream_bits[-L:], C)
    full_keystream_bits.append(nxt)

# Convert bits back to bytes
def bits_to_bytes(bits):
    result = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        result.append(byte)
    return bytes(result)

full_keystream = bits_to_bytes(full_keystream_bits)

# ── 6. Decrypt ───────────────────────────────────────────────────────────────
plaintext = bytes([c ^ k for c, k in zip(ciphertext, full_keystream)])

with open("challenge_decrypted.png", "wb") as f:
    f.write(plaintext)

print(f"\n[+] Decrypted file saved as: challenge_decrypted.png")
print(f"[+] PNG header check: {plaintext[:8].hex()} "
      f"({'OK' if plaintext[:8] == PNG_MAGIC else 'MISMATCH'})")
