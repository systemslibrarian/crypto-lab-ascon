"""The two Ascon nonce games of the page, for your own computer.

Exercise "ascon-nonce-reuse": the lab encrypts a known 16-byte message and a
secret 16-byte target with the same Ascon-AEAD128 key and the same nonce.
Exercise "ascon-fresh-nonce": the same, but the target gets its own nonce.

Your program gets an oracle with one method, capture(None), which returns a
dict with "known_plaintext", "known_ciphertext" and "target_ciphertext" (16
bytes each). Call it exactly once and return the 16-byte target plaintext.
The rules, limits, messages and order of checks are the same as on the page.
"""

import secrets
from dataclasses import dataclass

from ascon import encrypt

EXERCISES = ("ascon-nonce-reuse", "ascon-fresh-nonce")
TARGET_BYTES = 16
CAPTURE_BUDGET = 1


class GameError(Exception):
    """A broken rule. The game ends as an error, never as a win."""


@dataclass(frozen=True)
class Result:
    won: bool
    title: str
    detail: str


class CaptureGame:
    def __init__(self, exercise="ascon-nonce-reuse", key=None, nonce=None, known=None, target=None, target_nonce=None):
        if exercise not in EXERCISES:
            raise ValueError(f"unknown exercise {exercise!r}; choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        # The same order of draws as the page: key, nonce, known, target, then
        # the target's own nonce in the fresh-nonce exercise.
        self._key = secrets.token_bytes(16) if key is None else key
        self._nonce = secrets.token_bytes(16) if nonce is None else nonce
        self._known = secrets.token_bytes(TARGET_BYTES) if known is None else known
        self._target = secrets.token_bytes(TARGET_BYTES) if target is None else target
        if exercise == "ascon-fresh-nonce":
            self._target_nonce = secrets.token_bytes(16) if target_nonce is None else target_nonce
        else:
            if target_nonce is not None:
                raise ValueError("the same-nonce exercise uses one nonce for both messages")
            self._target_nonce = self._nonce
        values = (self._key, self._nonce, self._known, self._target, self._target_nonce)
        if any(type(value) is not bytes or len(value) != 16 for value in values):
            raise ValueError("key, nonces, known and target must be exactly 16 bytes")
        self._known_ciphertext, self._known_tag = encrypt(self._key, self._nonce, self._known)
        self._target_ciphertext, self._target_tag = encrypt(self._key, self._target_nonce, self._target)
        self._calls = 0
        self._captured = False
        self._closed = False
        self._failed = False

    def _assert_open(self):
        if self._closed or self._failed:
            raise GameError("This game has ended. Start a fresh game.")

    def _fail(self, error):
        self._failed = True
        raise error

    def capture(self, argument):
        """capture(None) -> dict of known_plaintext, known_ciphertext, target_ciphertext.

        run_game.py passes the argument as the page does: oracle.capture() arrives
        as [], one argument as itself and several arguments as a list.
        """
        self._assert_open()
        self._calls += 1
        if self._calls > CAPTURE_BUDGET:
            self._fail(GameError(
                f"Over budget: this game allows {CAPTURE_BUDGET} oracle call, and your program made call "
                f"number {self._calls} (oracle.capture). The game ends as an error, never a win."
            ))
        if argument is not None:
            self._fail(TypeError("Call capture(None)."))
        self._captured = True
        return {
            "known_plaintext": self._known,
            "known_ciphertext": self._known_ciphertext,
            "target_ciphertext": self._target_ciphertext,
        }

    def finish(self, answer):
        """Judge the returned answer once. The page checks in the same order."""
        if type(answer) is not bytes:
            self._fail(TypeError("recover(oracle) must return bytes, not text, a number or a list."))
        if len(answer) != TARGET_BYTES:
            self._fail(ValueError(
                f"Wrong length: recover(oracle) must be exactly {TARGET_BYTES} bytes (1 block), but you sent {len(answer)}."
            ))
        self._assert_open()
        self._closed = True
        if not self._captured:
            return Result(False, "Capture not requested", "Call capture(None) once before returning the target plaintext.")
        if answer == self._target:
            return Result(True, "Target block recovered", "The 16 returned bytes exactly match the hidden target plaintext.")
        detail = "The returned bytes do not match the hidden 16-byte target plaintext."
        if self._exercise == "ascon-fresh-nonce":
            detail += " Each message had its own nonce, so the known pair tells you nothing about the target."
        return Result(False, "Recovered bytes rejected", detail)


def create_game(exercise="ascon-nonce-reuse"):
    """A fresh game with new secrets drawn by the secrets module."""
    return CaptureGame(exercise)
