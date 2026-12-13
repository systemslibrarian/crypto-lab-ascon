"""Native mirror of the browser's one-block Ascon nonce-reuse game."""

import secrets

from ascon import encrypt

TARGET_BYTES = 16


class GameError(Exception):
    pass


class CaptureGame:
    def __init__(self, key=None, nonce=None, known=None, target=None):
        self._key = secrets.token_bytes(16) if key is None else key
        self._nonce = secrets.token_bytes(16) if nonce is None else nonce
        self._known = secrets.token_bytes(TARGET_BYTES) if known is None else known
        self._target = secrets.token_bytes(TARGET_BYTES) if target is None else target
        if any(type(value) is not bytes or len(value) != TARGET_BYTES for value in (self._key, self._nonce, self._known, self._target)):
            raise ValueError("key, nonce, known and target must be exactly 16 bytes")
        self._known_ciphertext, self._known_tag = encrypt(self._key, self._nonce, self._known)
        self._target_ciphertext, self._target_tag = encrypt(self._key, self._nonce, self._target)
        self._capture_calls = 0
        self._closed = False
        self._failure = None

    def _check(self):
        if self._failure is not None:
            raise GameError(str(self._failure))
        if self._closed:
            raise GameError("This game has ended")

    def _fail(self, message):
        self._failure = GameError(message)
        raise self._failure

    def capture(self, argument):
        self._check()
        if argument is not None:
            self._fail("Call capture(None)")
        self._capture_calls += 1
        if self._capture_calls > 1:
            self._fail("capture may be called once")
        return {
            "known_plaintext": self._known,
            "known_ciphertext": self._known_ciphertext,
            "target_ciphertext": self._target_ciphertext,
        }

    def finish(self, answer):
        self._check()
        if type(answer) is not bytes:
            self._fail("recover(oracle) must return bytes")
        if len(answer) != TARGET_BYTES:
            self._fail("recover(oracle) must return exactly 16 bytes")
        self._closed = True
        return self._capture_calls == 1 and answer == self._target


def create_game():
    return CaptureGame()
