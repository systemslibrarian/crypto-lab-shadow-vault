import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))

from labkit.game import ShadowGame


class KitTests(unittest.TestCase):
    def test_fixture_schema_and_lengths(self):
        vectors = json.loads((ROOT / "fixtures" / "vectors.json").read_text())
        self.assertEqual(len(bytes.fromhex(vectors["random_hex"])), vectors["fixed_size"])
        self.assertEqual(len(bytes.fromhex(vectors["hidden_hex"])), vectors["fixed_size"])
        self.assertGreater(vectors["message_length"], 0)
        self.assertLessEqual(vectors["message_length"], 255)

    def test_leaky_length_attack_is_exact(self):
        for bit in (0, 1):
            game = ShadowGame("leaky-length", bit)
            sample = game.container()
            guess = 1 if len(sample["data"]) > sample["fixed_size"] else 0
            self.assertTrue(game.finish(guess))

    def test_honest_constant_control_is_exact_half_on_paired_prior(self):
        wins = sum(ShadowGame("honest", bit).finish(0) for bit in (0, 1))
        self.assertEqual(wins, 1)

    def test_budgets_types_and_closed_state_fail_closed(self):
        game = ShadowGame("honest", 0)
        game.container()
        with self.assertRaisesRegex(RuntimeError, "may be called once"):
            game.container()
        with self.assertRaisesRegex(RuntimeError, "may be called once"):
            game.finish(0)
        for bad in (True, False, 2, -1, "0", None):
            candidate = ShadowGame("honest", 0)
            with self.assertRaisesRegex(TypeError, "exactly integer"):
                candidate.finish(bad)
        closed = ShadowGame("honest", 0)
        self.assertTrue(closed.finish(0))
        with self.assertRaisesRegex(RuntimeError, "already closed"):
            closed.container()


if __name__ == "__main__":
    unittest.main()
