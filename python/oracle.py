"""The game of this kit: create_game() makes one fresh game, as the page does for every game.

run_game.py calls create_game() and keeps the game in its own process. Your
program only gets an oracle with one method, container.
"""

from labkit.game import EXERCISES, GameError, ShadowGame


def create_game(exercise="leaky-length"):
    """A fresh game: new fair bit, new random filler and a new stand-in container."""
    return ShadowGame(exercise)


def new_game(exercise="leaky-length"):
    """The earlier name of create_game()."""
    return create_game(exercise)


__all__ = ["EXERCISES", "GameError", "ShadowGame", "create_game", "new_game"]
