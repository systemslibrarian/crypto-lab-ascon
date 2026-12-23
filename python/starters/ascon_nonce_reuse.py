def recover(oracle) -> bytes:
    capture = oracle.capture(None)  # call it once: a dict of three 16-byte values
    known_plaintext = capture["known_plaintext"]
    known_ciphertext = capture["known_ciphertext"]
    target_ciphertext = capture["target_ciphertext"]
    # TODO: work out the hidden target plaintext from these three values.
    return bytes(16)  # 16 zero bytes: a guess that almost never wins
