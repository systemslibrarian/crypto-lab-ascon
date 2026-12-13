#!/usr/bin/env python3
"""Run a Python recovery program against fresh one-block Ascon reuse games."""

import argparse
import math
import sys
from pathlib import Path

from labkit import helpers
from oracle import create_game


def load_program(path):
    source = Path(path).read_text(encoding="utf-8")
    code = compile(source, str(path), "exec")

    def instantiate():
        namespace = {"__name__": "__student__"}
        namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
        exec(code, namespace)
        program = namespace.get("recover")
        if not callable(program):
            raise SystemExit(f"{path}: define def recover(oracle) -> bytes:")
        return program

    return instantiate


def wilson(successes, trials):
    z = 1.959963984540054
    rate = successes / trials
    scale = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return center - radius, center + radius


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program")
    parser.add_argument("--trials", type=int, default=20)
    args = parser.parse_args(argv)
    if not 1 <= args.trials <= 1000:
        raise SystemExit("--trials must be between 1 and 1000")
    instantiate = load_program(args.program)
    wins = 0
    for _ in range(args.trials):
        game = create_game()
        wins += int(game.finish(instantiate()(game)))
    low, high = wilson(wins, args.trials)
    print(f"{wins}/{args.trials} target blocks recovered; success {wins / args.trials:.4f}")
    print(f"Wilson 95% success interval {low:.4f} to {high:.4f}")
    print("Every trial sampled a fresh key, nonce, known block and target block.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
