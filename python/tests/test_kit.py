"""Tests of the take-home kit: the same game, rules, refusals and results as the page.

Run them with:  python3 -m unittest discover -s tests
"""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as kit  # noqa: E402
from labkit.game import GameError, ShadowGame  # noqa: E402
from oracle import EXERCISES, create_game  # noqa: E402

VECTORS = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
STARTER = (ROOT / "starters" / "honest.py").read_text(encoding="utf-8")
LEAKY_SOLUTION = (ROOT / "solutions" / "leaky_length.py").read_text(encoding="utf-8")
HONEST_SOLUTION = (ROOT / "solutions" / "honest.py").read_text(encoding="utf-8")


class Entropy:
    """Deterministic draws: the first byte is the hidden bit, every later draw is a counter pattern."""

    def __init__(self, bit):
        self.bit = bit
        self.sizes = []

    def __call__(self, size):
        self.sizes.append(size)
        if len(self.sizes) == 1:
            return bytes([self.bit])
        return bytes([len(self.sizes) % 256]) * size


def fixture_game(exercise, bit):
    base = bytes.fromhex(VECTORS["random_hex" if bit == 0 else "hidden_hex"])
    return ShadowGame(exercise, fixture={
        "bit": bit, "base_bytes": base, "fixed_size": VECTORS["fixed_size"], "message_length": VECTORS["message_length"],
    })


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
    return "def adversary(oracle) -> int:\n" + "".join(f"    {line}\n" for line in body.splitlines())


class GameRules(unittest.TestCase):
    def test_constants_match_the_page(self):
        self.assertEqual(EXERCISES, ("honest", "leaky-length"))
        self.assertEqual((kit.FIXED_SIZE, kit.SLOT_SIZE, kit.SEALED_SIZE, kit.OFFSET_RANGE), (4096, 1365, 1381, 2715))
        self.assertEqual(len(kit.random_label("hidden").encode()), 43)
        self.assertEqual(run_game.TIME_LIMIT, 4.0)

    def test_fixture_reproduces_the_page_exposure(self):
        for bit in (0, 1):
            data = fixture_game("honest", bit).container()
            self.assertEqual(data["fixed_size"], VECTORS["fixed_size"])
            self.assertEqual(data["data"], bytes.fromhex(VECTORS["random_hex" if bit == 0 else "hidden_hex"]))
        self.assertEqual(len(fixture_game("leaky-length", 0).container()["data"]), VECTORS["fixed_size"])
        leaky = fixture_game("leaky-length", 1).container()["data"]
        self.assertEqual(leaky, bytes.fromhex(VECTORS["hidden_hex"]) + bytes([VECTORS["message_length"]]))

    def test_expose_refuses_wrong_sizes_and_markers(self):
        with self.assertRaisesRegex(GameError, "declared fixed size"):
            kit.expose("honest", 0, bytes(2), 3, 1)
        for marker in (0, 256, True):
            with self.assertRaisesRegex(GameError, "fit in one byte"):
                kit.expose("leaky-length", 1, bytes(2), 2, marker)
        self.assertEqual(kit.expose("leaky-length", 0, bytes(2), 2, 0), bytes(2))

    def test_stand_in_container_layout(self):
        real, decoy = kit.random_label("hidden"), kit.random_label("cover")
        draws = []

        def recording(size):
            value = os.urandom(size)
            draws.append(value)
            return value

        container, layout = kit.build_container(real, decoy, recording)
        self.assertEqual(len(container), kit.FIXED_SIZE)
        (real_offset, real_key), (decoy_offset, decoy_key) = layout
        self.assertGreaterEqual(abs(real_offset - decoy_offset), kit.SEALED_SIZE)
        for offset, key, message in ((real_offset, real_key, real), (decoy_offset, decoy_key, decoy)):
            self.assertLess(offset, kit.OFFSET_RANGE)
            slot = kit.unseal(key, container[offset:offset + kit.SEALED_SIZE])
            self.assertEqual(int.from_bytes(slot[:4], "little"), len(message))
            self.assertEqual(slot[4:4 + len(message)].decode(), message)
        filler = draws[0]
        covered = set(range(real_offset, real_offset + kit.SEALED_SIZE)) | set(range(decoy_offset, decoy_offset + kit.SEALED_SIZE))
        self.assertTrue(all(container[i] == filler[i] for i in range(kit.FIXED_SIZE) if i not in covered))
        with self.assertRaises(GameError):
            kit.unseal(real_key, bytes(kit.SEALED_SIZE))

    def test_both_worlds_make_the_same_draws(self):
        # A program could time the gap between games; both worlds must do the same work.
        sizes = {}
        for bit in (0, 1):
            entropy = Entropy(bit)
            game = ShadowGame("honest", entropy)
            self.assertEqual(game.finish(bit).won, True)
            sizes[bit] = entropy.sizes
        self.assertEqual(sizes[0], sizes[1])
        self.assertEqual(sizes[0].count(kit.FIXED_SIZE), 2)  # the filler and the container's own filler

    def test_random_world_gets_the_filler_and_hidden_world_the_container(self):
        zero = ShadowGame("honest", Entropy(0)).container()["data"]
        one = ShadowGame("honest", Entropy(1)).container()["data"]
        self.assertNotEqual(zero, one)
        self.assertEqual(len(zero), len(one))
        self.assertEqual(len(set(zero)), 1)  # Entropy's filler is one repeated byte; the container is not
        self.assertGreater(len(set(one)), 1)

    def test_fresh_bit_filler_and_container_in_every_game(self):
        games = [create_game("honest") for _ in range(64)]
        self.assertEqual({game._bit for game in games}, {0, 1})  # fails with chance 2^-63
        self.assertEqual(len({game.container()["data"] for game in games}), 64)

    def test_marker_only_in_the_leaky_hidden_world(self):
        for bit in (0, 1):
            honest = ShadowGame("honest", Entropy(bit)).container()
            self.assertEqual(len(honest["data"]), honest["fixed_size"])
            leaky = ShadowGame("leaky-length", Entropy(bit)).container()
            self.assertEqual(len(leaky["data"]), kit.FIXED_SIZE + bit)
            if bit:
                self.assertEqual(leaky["data"][-1], 43)

    def test_outcome_words_match_the_page(self):
        game = fixture_game("honest", 1)
        game.container()
        loss = game.finish(0)
        self.assertEqual((loss.won, loss.title, loss.detail), (False, "Incorrect class", "Your guess was 0; the hidden class was 1."))
        win = fixture_game("leaky-length", 0).finish(0)
        self.assertEqual((win.won, win.title, win.detail), (True, "Correct class", "Your guess was 0; the hidden class was 0."))

    def test_one_call_without_argument_and_sticky_refusals(self):
        for empty in (None, []):
            self.assertIn("data", fixture_game("honest", 0).container(empty))
        for argument in ("x", 0, False, [[]], {}, [1]):
            game = fixture_game("honest", 0)
            with self.assertRaisesRegex(GameError, "takes no argument"):
                game.container(argument)
            with self.assertRaisesRegex(GameError, "takes no argument"):
                game.container()
            with self.assertRaisesRegex(GameError, "takes no argument"):
                game.finish(0)
        twice = fixture_game("honest", 0)
        twice.container()
        with self.assertRaisesRegex(GameError, "may be called once"):
            twice.container()
        with self.assertRaisesRegex(GameError, "may be called once"):
            twice.finish(0)

    def test_answers_and_closed_games(self):
        for bad in (True, False, 2, -1, "0", None, 1.0):
            with self.assertRaisesRegex(GameError, "exactly integer 0 or 1"):
                fixture_game("honest", 0).finish(bad)
        closed = fixture_game("honest", 0)
        self.assertTrue(closed.finish(0).won)
        with self.assertRaisesRegex(GameError, "already closed"):
            closed.container()
        with self.assertRaisesRegex(GameError, "already closed"):
            closed.finish(0)


class Runner(unittest.TestCase):
    def test_kit_files_match_the_page(self):
        self.assertEqual((ROOT / "starters" / "leaky_length.py").read_text(encoding="utf-8"), STARTER)
        self.assertIn("# TODO", STARTER)
        page = ROOT.parent / "src" / "student-challenge.ts"
        if page.exists():  # the kit zip has no src/
            text = page.read_text(encoding="utf-8")
            for source in (STARTER, LEAKY_SOLUTION, HONEST_SOLUTION):
                self.assertIn(source, text)

    def test_solutions_and_starter(self):
        for bit in (0, 1):
            self.assertTrue(play(LEAKY_SOLUTION, ShadowGame("leaky-length", Entropy(bit))).won)
            self.assertEqual(play(LEAKY_SOLUTION, ShadowGame("honest", Entropy(bit))).guess, 0)
            self.assertEqual(play(STARTER, ShadowGame("leaky-length", Entropy(bit))).guess, 0)
            self.assertEqual(play(HONEST_SOLUTION, ShadowGame("honest", Entropy(bit))).guess, 0)

    def test_the_program_gets_only_container(self):
        for body, message in [
            ("return oracle._bit", "The oracle has no method '_bit'. This game offers: container."),
            ("return oracle.finish(1)", "The oracle has no method 'finish'. This game offers: container."),
            ("oracle._bit = 1\nreturn 1", "The oracle is read-only."),
        ]:
            self.assertTrue(stopped(program(body), fixture_game("honest", 1)).endswith(message))

    def test_the_game_is_not_in_the_program_process(self):
        search = program(
            "import gc, sys\n"
            "for value in gc.get_objects():\n"
            "    if type(value).__name__ == 'ShadowGame' or (isinstance(value, dict) and isinstance(value.get('_bit'), int) and isinstance(value.get('_data'), (bytes, bytearray))):\n"
            "        raise RuntimeError('found the game')\n"
            "frame = sys._getframe()\n"
            "while frame is not None:\n"
            "    if any(type(v).__name__ == 'ShadowGame' for v in frame.f_locals.values()):\n"
            "        raise RuntimeError('found the game')\n"
            "    frame = frame.f_back\n"
            "oracle.container()\n"
            "return 1"
        )
        self.assertTrue(play(search, fixture_game("honest", 1)).won)

    def test_the_search_finds_a_game_in_its_own_process(self):
        # The same search, with a game made inside the program's process, must find it.
        planted = program(
            "import gc, sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from labkit.game import ShadowGame\n"
            "planted = ShadowGame('honest')\n"
            "for value in gc.get_objects():\n"
            "    if type(value).__name__ == 'ShadowGame' or (isinstance(value, dict) and isinstance(value.get('_bit'), int) and isinstance(value.get('_data'), (bytes, bytearray))):\n"
            "        raise RuntimeError('found the game')\n"
            "return 1"
        )
        self.assertIn("found the game", stopped(planted, fixture_game("honest", 1)))

    def test_page_conversions(self):
        self.assertTrue(play(program("oracle.container()\nreturn True"), fixture_game("honest", 1)).won)
        self.assertTrue(play(program("oracle.container()\nreturn False"), fixture_game("honest", 0)).won)
        for call in ("oracle.container(None)", "oracle.container([])", "oracle.container(())"):
            self.assertTrue(play(program(f"s = {call}\nreturn 1 if len(s['data']) > s['fixed_size'] else 0"), fixture_game("leaky-length", 1)).won, call)

    def test_refusals_end_the_game_even_when_caught(self):
        cases = [
            ("try:\n    oracle.container('please')\nexcept Exception:\n    pass\ns = oracle.container()\nreturn 1 if len(s['data']) > s['fixed_size'] else 0", "container takes no argument."),
            ("oracle.container(1, 2)\nreturn 1", "container takes no argument."),
            ("oracle.container()\ntry:\n    oracle.container()\nexcept Exception:\n    pass\nreturn 1", "container may be called once."),
            ("try:\n    oracle.container(2 ** 60)\nexcept Exception:\n    pass\nreturn 1", "is too large to send"),
            ("return 1.0", "adversary(oracle) must return the number 0 or 1."),
            ("return 2", "adversary(oracle) must return the number 0 or 1."),
            ("return '1'", "adversary(oracle) must return the number 0 or 1."),
            ("pass", "finished without returning anything"),
            ("raise ValueError('student test failure')", "Line 2: ValueError: student test failure"),
            ("raise SystemExit(0)", "SystemExit"),
        ]
        for bit in (0, 1):
            for body, message in cases:
                self.assertIn(message, stopped(program(body), fixture_game("leaky-length", bit)), body)

    def test_async_programs_must_await(self):
        awaited = "async def adversary(oracle) -> int:\n    s = await oracle.container()\n    return 1 if len(s['data']) > s['fixed_size'] else 0\n"
        self.assertTrue(play(awaited, fixture_game("leaky-length", 1)).won)
        forgot = "async def adversary(oracle) -> int:\n    oracle.container()\n    return 1\n"
        self.assertIn("Await every oracle.container call", stopped(forgot, fixture_game("leaky-length", 1)))

    def test_time_limit(self):
        started = time.monotonic()
        self.assertIn("took longer than 0.5 seconds", stopped(program("while True:\n    pass"), fixture_game("honest", 0), time_limit=0.5))
        self.assertLess(time.monotonic() - started, 10)

    def test_a_process_that_ended_between_two_games_stops_the_batch(self):
        with run_game.Runner(STARTER) as runner:
            runner.play(fixture_game("honest", 0))
            runner.process.kill()
            runner.process.wait()
            with self.assertRaisesRegex(run_game.GameStopped, "ended its Python process"):
                runner.play(fixture_game("honest", 0))

    def test_the_reply_holds_only_the_data_and_the_public_size(self):
        check = program("s = oracle.container()\nreturn 1 if sorted(s) == ['data', 'fixed_size'] and type(s['data']) is bytes and type(s['fixed_size']) is int else 0")
        self.assertTrue(play(check, fixture_game("honest", 1)).won)

    def test_timing_between_games_tells_nothing(self):
        # The program measures the time since the previous game and guesses 1 after a long gap.
        timing = program(
            "import sys, time\n"
            "now = time.perf_counter()\n"
            "state = sys.modules.setdefault('_timing_state', type(sys)('_timing_state'))\n"
            "gaps = state.__dict__.setdefault('gaps', [])\n"
            "last = state.__dict__.get('last')\n"
            "oracle.container()\n"
            "guess = 0\n"
            "if last is not None:\n"
            "    gaps.append(now - last)\n"
            "    guess = 1 if now - last > sorted(gaps)[len(gaps) // 2] else 0\n"
            "state.last = time.perf_counter()\n"
            "return guess"
        )
        with run_game.Runner(timing) as runner:
            wins = sum(runner.play(create_game("honest")).won for _ in range(300))
        self.assertLessEqual(wins, 190)  # Binomial(300, 1/2) exceeds 190 with chance below 1e-5

    def test_summary_counts_both_worlds(self):
        lines = run_game.summary("honest", [kit.Outcome(1, 1), kit.Outcome(1, 1), kit.Outcome(0, 0), kit.Outcome(0, 1)])
        self.assertEqual(lines[0], "honest: 3/4 wins, success rate 75.00%")
        self.assertTrue(lines[1].startswith("signed advantage 2 x success - 1 = +0.5000"))
        self.assertIn("bit 1: 2 games, guess 0 in 0, guess 1 in 2", lines)
        self.assertIn("bit 0: 2 games, guess 0 in 1, guess 1 in 1", lines)

    def test_run_game_as_a_command(self):
        def command(*arguments):
            return subprocess.run(
                [sys.executable, str(ROOT / "run_game.py"), *arguments],
                capture_output=True, text=True, cwd=tempfile.gettempdir(), timeout=120,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )

        solution = str(ROOT / "solutions" / "leaky_length.py")
        result = command(solution, "--trials", "12")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("leaky-length: 12/12 wins, success rate 100.00%", result.stdout)
        self.assertEqual(result.stdout.count("WIN "), 12)
        honest = command(str(ROOT / "starters" / "honest.py"), "--trials", "20")
        self.assertEqual(honest.returncode, 0, honest.stderr)
        self.assertIn("honest: ", honest.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text(program("return oracle._bit"), encoding="utf-8")
            refused = command(str(cheat), "--exercise", "honest", "--trials", "3")
            unnamed = command(str(cheat), "--trials", "3")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1 stopped: Line 2: AttributeError: The oracle has no method '_bit'", refused.stdout)
        self.assertIn("never counted as a loss", refused.stdout)
        self.assertIn("Add --exercise", unnamed.stderr)
        self.assertNotEqual(command(solution, "--trials", "0").returncode, 0)


if __name__ == "__main__":
    unittest.main()
