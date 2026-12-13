from labkit.game import ShadowGame


def new_game(exercise="leaky-length", bit=None):
    """Create the same public byte-game contract used by the browser Challenge."""
    return ShadowGame(exercise=exercise, bit=bit)
