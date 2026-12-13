# Ascon Python Challenge kit

Write `def recover(oracle) -> bytes:` and return the exact 16-byte target
plaintext. One `oracle.capture(None)` call returns `known_plaintext`,
`known_ciphertext`, and `target_ciphertext`, each exactly 16 bytes.

Every trial samples a fresh Ascon-AEAD128 key, nonce, known block, and target
block. The same key and nonce protect both one-block messages with empty
associated data. Authentication tags are not exposed. The checker accepts only
a strict 16-byte return exactly equal to the hidden target.

Run the included solution and tests with Python 3; no dependencies are needed:

```bash
python3 run_game.py solutions/recover_reuse.py --trials 20
python3 -m unittest discover -s tests -v
```

`ascon.py` independently mirrors NIST SP 800-232 and is checked against two
published vectors, including a message longer than one 16-byte rate block. It
is readable teaching code, not hardened production cryptography. The Challenge
demonstrates exact first-block leakage under deliberate nonce reuse; it does
not expose a tag, produce a forgery, or reproduce later-block state-recovery
conditions.
