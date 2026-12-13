import argparse
import importlib.util
import math
from pathlib import Path

from labkit.game import ShadowGame


def load_adversary(path):
    spec = importlib.util.spec_from_file_location("student_program", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Could not load the student program.")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    adversary = getattr(module, "adversary", None)
    if not callable(adversary):
        raise TypeError("Define def adversary(oracle) -> int:")
    return adversary


def wilson(wins, trials):
    z = 1.959963984540054
    rate = wins / trials
    denominator = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / denominator
    margin = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / denominator
    return center - margin, center + margin


def main():
    parser = argparse.ArgumentParser(description="Run a Shadow Vault Challenge program.")
    parser.add_argument("program", type=Path)
    parser.add_argument("--exercise", choices=("honest", "leaky-length"), default="leaky-length")
    parser.add_argument("--trials", type=int, default=20)
    args = parser.parse_args()
    if args.trials < 1 or args.trials > 500:
        raise SystemExit("trials must be between 1 and 500")
    adversary = load_adversary(args.program)
    wins = 0
    for _ in range(args.trials):
        game = ShadowGame(args.exercise)
        wins += int(game.finish(adversary(game)))
    rate = wins / args.trials
    low, high = wilson(wins, args.trials)
    print(f"{wins}/{args.trials} correct classes; success {rate:.4f}; signed advantage {2 * rate - 1:.4f}")
    print(f"Wilson 95% success interval {low:.4f} to {high:.4f}; transformed advantage interval {2 * low - 1:.4f} to {2 * high - 1:.4f}")
    print("The home kit uses frozen cross-runtime adapter fixtures; the browser hidden world constructs fresh real Rust/WASM containers.")


if __name__ == "__main__":
    main()
