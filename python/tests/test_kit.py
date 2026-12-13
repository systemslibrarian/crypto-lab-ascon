import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ascon import encrypt
from oracle import CaptureGame, GameError
from run_game import load_program


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures" / "capture.json").read_text(encoding="utf-8"))
        cls.solution = staticmethod(load_program(ROOT / "solutions" / "recover_reuse.py"))

    def fixture_game(self):
        return CaptureGame(
            bytes.fromhex(self.fixture["key"]),
            bytes.fromhex(self.fixture["nonce"]),
            bytes.fromhex(self.fixture["known_plaintext"]),
            bytes.fromhex(self.fixture["target_plaintext"]),
        )

    def test_native_ascon_independently_reproduces_browser_fixture(self):
        game = self.fixture_game()
        capture = game.capture(None)
        self.assertEqual(capture["known_ciphertext"].hex(), self.fixture["known_ciphertext"])
        self.assertEqual(capture["target_ciphertext"].hex(), self.fixture["target_ciphertext"])

    def test_longer_than_one_rate_block_matches_published_kat(self):
        vector = self.fixture["long_kat"]
        ciphertext, tag = encrypt(
            bytes.fromhex(self.fixture["key"]),
            bytes.fromhex(self.fixture["nonce"]),
            bytes.fromhex(vector["plaintext"]),
        )
        self.assertEqual(ciphertext.hex(), vector["ciphertext"])
        self.assertEqual(tag.hex(), vector["tag"])

    def test_known_solution_recovers_target_exactly(self):
        game = self.fixture_game()
        answer = self.solution()(game)
        self.assertEqual(answer, bytes.fromhex(self.fixture["target_plaintext"]))
        self.assertTrue(game.finish(answer))

    def test_result_and_oracle_validation_fail_closed(self):
        for action in (
            lambda game: game.capture(0),
            lambda game: game.finish("text"),
            lambda game: game.finish(bytearray(16)),
            lambda game: game.finish(bytes(15)),
        ):
            game = self.fixture_game()
            with self.assertRaises(GameError):
                action(game)
            with self.assertRaises(GameError):
                game.capture(None)
        duplicate = self.fixture_game()
        duplicate.capture(None)
        with self.assertRaises(GameError):
            duplicate.capture(None)

    def test_missing_capture_and_random_return_lose(self):
        self.assertFalse(self.fixture_game().finish(bytes(16)))
        game = self.fixture_game()
        game.capture(None)
        self.assertFalse(game.finish(bytes(16)))


if __name__ == "__main__":
    unittest.main()
