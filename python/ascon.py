"""Small, dependency-free Ascon-AEAD128 mirror for the take-home game.

The byte order, constants and phase order follow NIST SP 800-232. This module
is intentionally straightforward teaching code, not hardened production crypto.
"""

MASK64 = (1 << 64) - 1
IV_AEAD = 0x00001000808C0001
ROUND_CONSTANTS = (0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B)


def _rotr(value, amount):
    return ((value >> amount) | (value << (64 - amount))) & MASK64


def _round(state, constant):
    x0, x1, x2, x3, x4 = state
    x2 ^= constant
    x0 ^= x4
    x4 ^= x3
    x2 ^= x1
    t0 = x0 ^ ((~x1 & MASK64) & x2)
    t1 = x1 ^ ((~x2 & MASK64) & x3)
    t2 = x2 ^ ((~x3 & MASK64) & x4)
    t3 = x3 ^ ((~x4 & MASK64) & x0)
    t4 = x4 ^ ((~x0 & MASK64) & x1)
    x0, x1, x2, x3, x4 = (t0 & MASK64, t1 & MASK64, t2 & MASK64, t3 & MASK64, t4 & MASK64)
    x1 ^= x0
    x0 ^= x4
    x3 ^= x2
    x2 = ~x2 & MASK64
    return (
        (x0 ^ _rotr(x0, 19) ^ _rotr(x0, 28)) & MASK64,
        (x1 ^ _rotr(x1, 61) ^ _rotr(x1, 39)) & MASK64,
        (x2 ^ _rotr(x2, 1) ^ _rotr(x2, 6)) & MASK64,
        (x3 ^ _rotr(x3, 10) ^ _rotr(x3, 17)) & MASK64,
        (x4 ^ _rotr(x4, 7) ^ _rotr(x4, 41)) & MASK64,
    )


def _permute(state, first):
    for constant in ROUND_CONSTANTS[first:]:
        state = _round(state, constant)
    return state


def _load(block):
    return int.from_bytes(block, "little")


def _store(word):
    return word.to_bytes(8, "little")


def _rate(state):
    return bytearray(_store(state[0]) + _store(state[1]))


def _with_rate(state, rate):
    return (_load(rate[:8]), _load(rate[8:16]), state[2], state[3], state[4])


def _xor_and_pad_rate(state, chunk):
    rate = _rate(state)
    for index, value in enumerate(chunk):
        rate[index] ^= value
    rate[len(chunk)] ^= 1
    return _with_rate(state, rate)


def encrypt(key, nonce, plaintext, associated_data=b""):
    """Return ``(ciphertext, tag)`` for Ascon-AEAD128."""
    if type(key) is not bytes or len(key) != 16:
        raise ValueError("key must be exactly 16 bytes")
    if type(nonce) is not bytes or len(nonce) != 16:
        raise ValueError("nonce must be exactly 16 bytes")
    if type(plaintext) is not bytes or type(associated_data) is not bytes:
        raise TypeError("plaintext and associated_data must be bytes")
    k0, k1 = _load(key[:8]), _load(key[8:])
    state = _permute((IV_AEAD, k0, k1, _load(nonce[:8]), _load(nonce[8:])), 0)
    state = (state[0], state[1], state[2], state[3] ^ k0, state[4] ^ k1)

    if associated_data:
        offset = 0
        while offset + 16 <= len(associated_data):
            block = associated_data[offset:offset + 16]
            state = (state[0] ^ _load(block[:8]), state[1] ^ _load(block[8:]), state[2], state[3], state[4])
            state = _permute(state, 4)
            offset += 16
        state = _permute(_xor_and_pad_rate(state, associated_data[offset:]), 4)
    state = (state[0], state[1], state[2], state[3], state[4] ^ (1 << 63))

    ciphertext = bytearray()
    offset = 0
    while offset + 16 <= len(plaintext):
        block = plaintext[offset:offset + 16]
        state = (state[0] ^ _load(block[:8]), state[1] ^ _load(block[8:]), state[2], state[3], state[4])
        ciphertext.extend(_store(state[0]) + _store(state[1]))
        state = _permute(state, 4)
        offset += 16
    tail = plaintext[offset:]
    rate = _rate(state)
    for index, value in enumerate(tail):
        rate[index] ^= value
        ciphertext.append(rate[index])
    rate[len(tail)] ^= 1
    state = _with_rate(state, rate)

    state = (state[0], state[1], state[2] ^ k0, state[3] ^ k1, state[4])
    state = _permute(state, 0)
    state = (state[0], state[1], state[2], state[3] ^ k0, state[4] ^ k1)
    tag = _store(state[3]) + _store(state[4])
    return bytes(ciphertext), tag
