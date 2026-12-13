def recover(oracle) -> bytes:
    capture = oracle.capture(None)
    mask = xor(capture["known_plaintext"], capture["known_ciphertext"])
    return xor(capture["target_ciphertext"], mask)
