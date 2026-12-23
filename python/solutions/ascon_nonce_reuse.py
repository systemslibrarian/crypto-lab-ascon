def recover(oracle) -> bytes:
    capture = oracle.capture(None)
    # Same key and nonce: both first blocks were XORed with the same mask.
    mask = xor(capture["known_plaintext"], capture["known_ciphertext"])
    # Remove that mask from the target ciphertext to get the target plaintext.
    return xor(capture["target_ciphertext"], mask)
