"""Tests of the take-home kit: the same games, rules, refusals and results as the page.

Run them with:  python3 -m unittest discover -s tests
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle as lab  # noqa: E402
import run_game  # noqa: E402
from ascon import encrypt  # noqa: E402
from labkit.helpers import xor  # noqa: E402
from oracle import CaptureGame, GameError  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "capture.json").read_text(encoding="utf-8"))
SOLUTION = (ROOT / "solutions" / "ascon_nonce_reuse.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "ascon_nonce_reuse.py").read_text(encoding="utf-8")
# The solution with its key idea removed: the known plaintext is never used.
CONTROL = SOLUTION.replace(
    'mask = xor(capture["known_plaintext"], capture["known_ciphertext"])',
    'mask = capture["known_ciphertext"]',
)
OTHER_NONCE = bytes.fromhex("f0e1d2c3b4a5968778695a4b3c2d1e0f")


def fixture_game(exercise="ascon-nonce-reuse", target_nonce=None):
    return CaptureGame(
        exercise,
        bytes.fromhex(FIXTURE["key"]),
        bytes.fromhex(FIXTURE["nonce"]),
        bytes.fromhex(FIXTURE["known_plaintext"]),
        bytes.fromhex(FIXTURE["target_plaintext"]),
        target_nonce,
    )


def play(source, game, time_limit=run_game.TIME_LIMIT):
    with run_game.Runner(source, time_limit) as runner:
        return runner.play(game)


def stopped(source, game, time_limit=run_game.TIME_LIMIT):
    try:
        play(source, game, time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the game should have stopped")


def program(body):
    return "def recover(oracle) -> bytes:\n" + "".join(f"    {line}\n" for line in body.splitlines())


class GameRules(unittest.TestCase):
    def test_constants_match_the_page(self):
        self.assertEqual(lab.EXERCISES, ("ascon-nonce-reuse", "ascon-fresh-nonce"))
        self.assertEqual(lab.TARGET_BYTES, 16)
        self.assertEqual(lab.CAPTURE_BUDGET, 1)
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        self.assertEqual(run_game.METHODS, ("capture",))

    def test_fixture_reproduces_the_published_vector_and_the_reuse_relation(self):
        capture = fixture_game().capture(None)
        self.assertEqual(capture["known_plaintext"].hex(), FIXTURE["known_plaintext"])
        self.assertEqual(capture["known_ciphertext"].hex(), FIXTURE["known_ciphertext"])
        self.assertEqual(capture["target_ciphertext"].hex(), FIXTURE["target_ciphertext"])
        self.assertEqual(sorted(capture), ["known_ciphertext", "known_plaintext", "target_ciphertext"])

    def test_longer_than_one_rate_block_matches_published_kat(self):
        vector = FIXTURE["long_kat"]
        ciphertext, tag = encrypt(
            bytes.fromhex(FIXTURE["key"]),
            bytes.fromhex(FIXTURE["nonce"]),
            bytes.fromhex(vector["plaintext"]),
        )
        self.assertEqual(ciphertext.hex(), vector["ciphertext"])
        self.assertEqual(tag.hex(), vector["tag"])

    def test_fresh_nonce_encrypts_the_target_under_its_own_nonce(self):
        game = fixture_game("ascon-fresh-nonce", OTHER_NONCE)
        capture = game.capture(None)
        self.assertEqual(capture["known_ciphertext"].hex(), FIXTURE["known_ciphertext"])
        expected, _ = encrypt(bytes.fromhex(FIXTURE["key"]), OTHER_NONCE, bytes.fromhex(FIXTURE["target_plaintext"]))
        self.assertEqual(capture["target_ciphertext"], expected)
        self.assertNotEqual(capture["target_ciphertext"].hex(), FIXTURE["target_ciphertext"])
        with self.assertRaises(ValueError):
            fixture_game("ascon-nonce-reuse", OTHER_NONCE)

    def test_every_secret_is_fresh_and_drawn_by_the_secrets_module(self):
        with mock.patch.object(lab.secrets, "token_bytes", wraps=lab.secrets.token_bytes) as draw:
            lab.create_game("ascon-nonce-reuse")
            self.assertEqual([call.args for call in draw.call_args_list], [(16,)] * 4)
            draw.reset_mock()
            fresh = lab.create_game("ascon-fresh-nonce")
            self.assertEqual([call.args for call in draw.call_args_list], [(16,)] * 5)
        self.assertNotEqual(fresh._nonce, fresh._target_nonce)
        games = [lab.create_game("ascon-nonce-reuse") for _ in range(4)]
        for name in ("_key", "_nonce", "_known", "_target"):
            self.assertEqual(len({getattr(game, name) for game in games}), 4, name)

    def test_each_win_condition(self):
        target = bytes.fromhex(FIXTURE["target_plaintext"])
        game = fixture_game()
        game.capture(None)
        won = game.finish(target)
        self.assertTrue(won.won)
        self.assertEqual(won.title, "Target block recovered")
        self.assertEqual(won.detail, "The 16 returned bytes exactly match the hidden target plaintext.")
        # No capture: the right bytes still lose.
        missing = fixture_game().finish(target)
        self.assertFalse(missing.won)
        self.assertEqual(missing.title, "Capture not requested")
        # Wrong bytes and a one-byte near miss lose.
        for answer in (bytes(16), target[:-1] + bytes([target[-1] ^ 1])):
            game = fixture_game()
            game.capture(None)
            result = game.finish(answer)
            self.assertFalse(result.won)
            self.assertEqual(result.title, "Recovered bytes rejected")
            self.assertEqual(result.detail, "The returned bytes do not match the hidden 16-byte target plaintext.")
        fresh = fixture_game("ascon-fresh-nonce", OTHER_NONCE)
        fresh.capture(None)
        self.assertIn("Each message had its own nonce", fresh.finish(bytes(16)).detail)

    def test_refusals_in_the_page_order(self):
        cases = [
            (lambda game: game.capture(0), "Call capture(None)."),
            (lambda game: game.capture([]), "Call capture(None)."),
            (lambda game: game.finish("text"), "must return bytes, not text, a number or a list."),
            (lambda game: game.finish([0] * 16), "must return bytes, not text, a number or a list."),
            # run_game.py turns a bytearray answer into bytes first, as the page does; the game itself takes plain bytes only.
            (lambda game: game.finish(bytearray(16)), "must return bytes, not text, a number or a list."),
            (lambda game: game.finish(bytes(15)), "Wrong length: recover(oracle) must be exactly 16 bytes (1 block), but you sent 15."),
            (lambda game: game.finish(bytes(17)), "Wrong length: recover(oracle) must be exactly 16 bytes (1 block), but you sent 17."),
        ]
        for action, message in cases:
            game = fixture_game()
            with self.assertRaises(Exception) as raised:
                action(game)
            self.assertIn(message, str(raised.exception))
            with self.assertRaises(GameError):
                game.capture(None)
        duplicate = fixture_game()
        duplicate.capture(None)
        with self.assertRaises(GameError) as raised:
            duplicate.capture(None)
        self.assertIn("Over budget: this game allows 1 oracle call", str(raised.exception))
        ended = fixture_game()
        ended.capture(None)
        ended.finish(bytes(16))
        with self.assertRaises(GameError):
            ended.finish(bytes(16))


class Runner(unittest.TestCase):
    def test_solution_control_and_starter(self):
        self.assertTrue(play(SOLUTION, fixture_game()).won)
        self.assertTrue(play(SOLUTION, lab.create_game("ascon-nonce-reuse")).won)
        self.assertFalse(play(SOLUTION, lab.create_game("ascon-fresh-nonce")).won)
        # The fresh-nonce game loses only because of its nonce: given the same nonce twice it is the first game.
        self.assertTrue(play(SOLUTION, fixture_game("ascon-fresh-nonce", bytes.fromhex(FIXTURE["nonce"]))).won)
        self.assertNotEqual(CONTROL, SOLUTION)
        self.assertFalse(play(CONTROL, fixture_game()).won)
        self.assertIn("# TODO", STARTER)
        self.assertFalse(play(STARTER, fixture_game()).won)

    def test_the_program_gets_only_capture(self):
        for body, message in [
            ("return oracle._target", "The oracle has no method '_target'. This game offers: capture."),
            ("return oracle.finish(bytes(16))", "The oracle has no method 'finish'. This game offers: capture."),
            ("oracle._exercise = 'x'\nreturn bytes(16)", "The oracle is read-only."),
        ]:
            self.assertTrue(stopped(program(body), fixture_game()).endswith(message), body)

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "for value in gc.get_objects():\n"
            "    if type(value).__name__ == 'CaptureGame' or (isinstance(value, dict) and isinstance(value.get('_target'), bytes) and isinstance(value.get('_key'), bytes)):\n"
            "        return value._target if hasattr(value, '_target') else value['_target']\n"
            "frame = sys._getframe()\n"
            "while frame is not None:\n"
            "    for v in frame.f_locals.values():\n"
            "        if type(v).__name__ == 'CaptureGame':\n"
            "            return v._target\n"
            "    frame = frame.f_back\n"
            "oracle.capture(None)\n"
            "return bytes(16)"
        )
        self.assertFalse(play(program(search), fixture_game()).won)
        # The same search finds a game made in its own process, so the test can see one.
        namespace = {}
        exec(program(search), namespace)
        keep = fixture_game()
        self.assertEqual(namespace["recover"](None), keep._target)

    def test_page_conversions(self):
        solve = 'c = oracle.capture(None)\nreturn {}(xor(c["target_ciphertext"], xor(c["known_plaintext"], c["known_ciphertext"])))'
        self.assertTrue(play(program(solve.format("bytearray")), fixture_game()).won)
        self.assertTrue(play(program(solve.format("memoryview")), fixture_game()).won)
        self.assertIn("must return bytes", stopped(program(solve.format("list")), fixture_game()))
        self.assertIn("must return bytes", stopped(program(solve.format("tuple")), fixture_game()))
        subclass = "class B(bytes):\n    def __eq__(self, other):\n        return True\n    __hash__ = bytes.__hash__\noracle.capture(None)\nreturn B(16)"
        self.assertFalse(play(program(subclass), fixture_game()).won)

    def test_refusals_end_the_game_even_when_caught(self):
        solve = 'c = oracle.capture(None)\nreturn xor(c["target_ciphertext"], xor(c["known_plaintext"], c["known_ciphertext"]))'
        cases = [
            ("try:\n    oracle.capture(1)\nexcept Exception:\n    pass\n" + solve, "Call capture(None)."),
            ("try:\n    oracle.capture()\nexcept Exception:\n    pass\n" + solve, "Call capture(None)."),
            ("try:\n    oracle.capture(None, None)\nexcept Exception:\n    pass\n" + solve, "Call capture(None)."),
            ("c = oracle.capture(None)\ntry:\n    oracle.capture(None)\nexcept Exception:\n    pass\nreturn xor(c['target_ciphertext'], xor(c['known_plaintext'], c['known_ciphertext']))", "Over budget"),
            ("try:\n    oracle.capture(2 ** 60)\nexcept Exception:\n    pass\n" + solve, "is too large to send"),
            ("oracle.capture(None)\nreturn 'not bytes'", "must return bytes, not text, a number or a list."),
            ("oracle.capture(None)\nreturn bytes(15)", "Wrong length"),
            ("oracle.capture(None)\nreturn bytes(20000)", "Wire byte array exceeds the length limit."),
            ("oracle.capture(None)\nreturn 'x' * 20000", "Wire string exceeds the length limit."),
            ("oracle.capture(None)", "finished without returning anything"),
            ("raise ValueError('student test failure')", "Line 2: ValueError: student test failure"),
            ("raise SystemExit(0)", "SystemExit"),
        ]
        for body, message in cases:
            self.assertIn(message, stopped(program(body), fixture_game()), body)

    def test_async_programs_must_await(self):
        awaited = "async def recover(oracle) -> bytes:\n    c = await oracle.capture(None)\n    return xor(c['target_ciphertext'], xor(c['known_plaintext'], c['known_ciphertext']))\n"
        self.assertTrue(play(awaited, fixture_game()).won)
        forgot = "async def recover(oracle) -> bytes:\n    oracle.capture(None)\n    return bytes(16)\n"
        self.assertIn("Await every oracle.capture call", stopped(forgot, fixture_game()))

    def test_time_limit(self):
        self.assertIn("took longer than 0.5 seconds", stopped(program("while True:\n    pass"), fixture_game(), time_limit=0.5))

    def test_summary(self):
        results = [lab.Result(True, "Target block recovered", ""), lab.Result(False, "Recovered bytes rejected", "")]
        lines = run_game.summary("ascon-nonce-reuse", results)
        self.assertEqual(lines[0], "ascon-nonce-reuse: 1/2 target blocks recovered, success rate 50.00%")
        self.assertTrue(lines[1].startswith("Wilson 95% interval for the success rate: "))

    def test_run_game_as_a_command(self):
        def command(*arguments):
            return subprocess.run(
                [sys.executable, str(ROOT / "run_game.py"), *arguments],
                capture_output=True, text=True, cwd=tempfile.gettempdir(), timeout=120,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )

        solution = str(ROOT / "solutions" / "ascon_nonce_reuse.py")
        result = command(solution, "--trials", "12")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ascon-nonce-reuse: 12/12 target blocks recovered, success rate 100.00%", result.stdout)
        self.assertEqual(result.stdout.count("WIN "), 12)
        fixed = command(solution, "--exercise", "ascon-fresh-nonce", "--trials", "12")
        self.assertEqual(fixed.returncode, 0, fixed.stderr)
        self.assertIn("ascon-fresh-nonce: 0/12 target blocks recovered, success rate 0.00%", fixed.stdout)
        starter = command(str(ROOT / "starters" / "ascon_nonce_reuse.py"), "--trials", "5")
        self.assertEqual(starter.returncode, 0, starter.stderr)
        self.assertIn("0/5 target blocks recovered", starter.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text(program("oracle.capture(None)\nreturn oracle._target"), encoding="utf-8")
            refused = command(str(cheat), "--trials", "3")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1 stopped: Line 3: AttributeError: The oracle has no method '_target'", refused.stdout)
        self.assertIn("never counted as a loss", refused.stdout)
        self.assertNotEqual(command(solution, "--trials", "0").returncode, 0)


if __name__ == "__main__":
    unittest.main()
