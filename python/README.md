# Ascon nonce Challenge: Python kit

This kit plays the same two games as the Challenge on the page, on your own
computer. It needs Python 3.10 or newer and nothing else.

## Start here

```bash
python3 run_game.py starters/ascon_nonce_reuse.py
```

Open `starters/ascon_nonce_reuse.py`, fill in the `# TODO`, and run it again.
`solutions/ascon_nonce_reuse.py` is a worked answer.

## The two exercises

Both use Ascon-AEAD128 (NIST SP 800-232). Every game makes a new random key,
nonce, known message and target. Each message is exactly one 16-byte block,
with empty associated data. You never see the key, the nonces or the tags.

- `ascon-nonce-reuse` (the default): the lab encrypts a message you know and a
  secret target with the same key and the same nonce. This breaks the rule
  that every message under one key needs a new nonce.
- `ascon-fresh-nonce` (the fix): the same, but the target gets its own random
  nonce. Run the program that won the first exercise here and compare:

  ```bash
  python3 run_game.py solutions/ascon_nonce_reuse.py --exercise ascon-fresh-nonce
  ```

## What your program gets and returns

Write `def recover(oracle) -> bytes:`.

- Call `oracle.capture(None)` exactly once. It returns a dict with the keys
  `"known_plaintext"`, `"known_ciphertext"` and `"target_ciphertext"`,
  16 bytes each.
- Return exactly 16 bytes: the hidden target plaintext.

The helpers `hex`, `xor`, `blocks`, `concat`, `equal`, `complement` and
`fill` are already in scope, as on the page.

## How a game is won

A game is won only when you called `capture(None)` and the 16 bytes you return
are exactly the hidden target plaintext. Any other 16 bytes lose.

A game ends as an error, never as a win, and the batch stops when your program:

- calls `capture` a second time, or with anything other than `None`;
- returns something that is not bytes (text, a number, a list), or not
  exactly 16 bytes;
- raises an error, or runs longer than 4 seconds.

This holds even when your program catches the error. As on the page, your
program runs in a separate Python process: the oracle offers `capture` and
nothing else, and the game's secrets stay in the other process.

## What a win means

A win shows only what this one-block game leaks. It does not find the key and
does not forge a tag. In longer messages, the mask of a later block also
depends on the earlier plaintext blocks.

## What is in the kit

- `run_game.py`: plays fresh games and prints the wins and a 95% Wilson
  interval, as on the page. `--trials N` sets the number of games (default 20).
- `oracle.py`: the two games, with the same rules, limits and messages as the
  page.
- `ascon.py`: a short Ascon-AEAD128 written from NIST SP 800-232 for this
  classroom game. It is checked against two published test vectors, one of
  them longer than one 16-byte block. It is teaching code, not for real use.
- `fixtures/capture.json`: the published vectors and the expected ciphertexts.
- `tests/`: the kit's own tests. Run them with
  `python3 -m unittest discover -s tests`.
